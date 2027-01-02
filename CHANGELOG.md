# Changelog

*Detailed per-series notes for the 3.x line live in [docs/release-history/](docs/release-history/).*

## [7.4.4] - 2027-01-01

*A PATCH to 7.4.3 on the **stable** channel (both channels are offered it). It takes the two P1 rows and the five P2 rows the executing pass on 7.4.3 left open, and what was found while fixing them. Before it, a change over Live API could erase an option value Kea does not report where a sub-option of that option stood beside it, the Install button for a Kea daemon could remove ISC's Kea from an Ubuntu 26.04 host, and a save of an edit page could erase settings of Kea's that the page does not show. It adds one Kea host helper build (28), and no migration, no configuration setting and no sudoers line. No plugin is released with it. The next section lists what may need a step; most installs need none.*

### What an operator does or notices on the upgrade

- **Update the helper on a Kea host before you press Install there.** Install (Settings → Kea, card "Kea Package Status", and Author Kea Config) is the button beside a daemon the host lacks. Jen sends it only to helper build 28 or later, and the line of an older host says so and names the place: Settings → Kea, card "SSH to the Kea server", table "Kea host helper", **Update helper**. A host that has its daemons needs nothing, and everything else the helper does works on build 27 as before.
- **If Install on 7.4.3 or earlier removed ISC's Kea from an Ubuntu 26.04 host,** `docs/troubleshooting.md` has the way back ("An Install of 7.4.3 or earlier removed ISC's Kea and DHCP stopped"): one script that first only looks, then copies Kea's configuration and leases and compares the copy, and only then changes a package. Nothing of Kea's configuration or leases was deleted, but where `/var/lib/kea` was a link to another directory apt removed the link, and Kea put back by hand would start with no leases. The script asks where the leases are. On Ubuntu 22.04 and 26.04 systemd starts no service over such a link unless its unit was changed for that, so the script does not make the link there: it says so and prints how to copy the leases into `/var/lib/kea` instead. It also takes the distribution's AppArmor profiles out of the running kernel: they stay there after the packages are gone, and ISC's Kea does not start under them until the machine is restarted.
- **A Live API server that shows an option with no value beside sub-options of that option may refuse its next change until Kea has been restarted once.** This is the layout Kea documents for vendor options: option 43 with its sub-options at the same level, as PXE and a UniFi controller address are usually written. The notes of 7.4.3 said this layout needs nothing. That was wrong, and it is the case in which 7.4.3 could erase a value (below). A server that took a change on 7.4.3 since Kea last started is not refused, unless something else (a session of investigation logging, a reload, another program) has given Kea a configuration since, or the clocks of the two machines are more than two seconds apart. The sentence says to restart Kea on that host. It no longer says to delete the option on the Options page: that would have removed the value it was protecting.
- **Such a server with no SSH host is refused after every restart of Kea,** until it is given an SSH host under Settings → Kea, because without the file Jen cannot learn what Kea started from. In 7.4.3 this was so only for an option with no sub-options beside it.
- **Turning investigation logging on may be refused on a Live API server.** Logging writes Kea's file and makes Kea read it again, and that ends a value that only the running Kea holds, or puts the file's value in the place of another one. Where Jen cannot rule that out it writes nothing and says which option and what to do. It is refused as well where the running Kea has something its file does not hold, because another program changed Kea over its API and wrote no file. The sentence names the places, and a superadmin who wants the file to win ticks one box under the buttons and goes on. Where it is possible the sentence also names the revision to restore, which keeps what Kea runs. An edit of Kea's file that Kea has not read is refused as before; restart Kea there. Turning logging off, the sweep and the Kea host's own timer are never refused.
- **After a session of investigation logging a Live API server takes changes again without a restart of Kea.** In 7.4.3 and earlier the next change was refused with "the daemon has not loaded that edit" until Kea was restarted or reloaded. It takes them while logging is on, too. This needs helper build 28 on that host, whether you turn logging off or its time runs out (press **Update helper** there). Where its time ran out, Jen learns of it within about a minute, and a change made before that is still refused with that sentence. Two cases are left. A server that shows an option with no value refuses changes while logging is on, as in 7.4.3; the refusal says how to go on. And after the session such a server, on a Kea that logs to stdout, as ISC's packages set it up, or at a level above INFO, is still refused until Kea is restarted. A `kea-dhcp4` logger that writes INFO to a file with `flush` true lifts it.
- **An import into two or more servers that 7.4.3 refused over a name or a spelling now goes through,** and an import into servers that really differ in a client class, a neighboring subnet or a server-wide setting is now refused where 7.4.3 wrote it. The sentence names the thing, each server's value and both ways out.
- **Where Kea's file has a letter such as é in it, a save on File over SSH is refused until that host's helper is updated.** Press **Update helper** (Settings → Kea) and save again. An earlier release changed such a text and the update does not put it back: item 14 of `docs/upgrading.md`.
- **The installer no longer calls a MariaDB that was removed "already installed".** Nothing to do on a box that is installed.
- **If your address pools have options or client classes of their own, look whether they are still there.** Every save of the IPv4 Edit Subnet page in 7.4.3 and earlier erased them, and the update does not put them back. Item 9 of `docs/upgrading.md` says how to look and how to put them back.
- **Before you upgrade Kea from 3.0 to 3.2, move the credentials Jen's forms wrote into files on the Kea host.** Without that step Kea 3.2 does not start. Item 11 of `docs/upgrading.md`, and "Kea 3.2 and credentials in clear text" below.

### Live API and option values Kea does not report

- **An option value Kea does not report is no longer erased where one of its own sub-options stands beside it.** 7.4.3 refused a change over Live API when Kea showed an option with no value and nobody knew whether the running Kea held bytes there. It made one exception: where a sub-option of that option stood at the same level, it took the sub-option as the reason for the empty answer. Kea serves both together. Option 43 with the bytes `0104c0a8010a` beside its sub-option 6 reached a client as `0104c0a8010a060108`, so the next change sent Kea a configuration without those bytes, the client lost them, and the line said the change had succeeded. That is options 43, 82 and 122, and 45, 56, 66, 94, 95 and 96 on kea-dhcp6. The exception is gone: such a server is refused like any other until Jen knows what the running Kea holds. On real Kea 3.0.5, 3.2.1 and 3.3.4, 7.4.3 sent the change and the client lost the bytes; 7.4.4 refused, sent no `config-set`, and after a restart of Kea the change went.
- **The same in a restore on File over SSH.** A revision that had been read from Kea's API was written over a file that held bytes beside a sub-option, and the bytes were replaced by nothing. The file's own entry is kept now.
- **One slow answer, or two clocks a few seconds apart, no longer locks a Live API server.** 7.4.3 named Kea's last change by a moment of the clock of Jen's host and believed its own record only when two readings lay within two seconds. One `status-get` answered three seconds late, or a Kea host whose clock stood three seconds from Jen's, deleted the record, and every change was refused until Kea restarted. Jen now names the change by Kea's own numbers: the process id, and `uptime` less `reload`, of one answer. A late answer and a clock do not move them. A `status-get` (up to three tries) follows a `config-set` on a server that shows such an option; every server that shows none is sent what 7.4.3 sent it. Inside a container Kea's process id is the same after every restart, so a record made at Kea's start, or within ten seconds of it, also keeps the second Kea started, by the Kea host's own clock (one more read over SSH after such a change).
- **Turning investigation logging on no longer ends a value that only the running Kea holds.** On a Live API server the reload ended an option value that an earlier release had saved over the API and that is in no file, and the line said "investigation logging on". The turn-on is refused there now, with nothing written. The sentence says to restart Kea once if no value is meant to be there, or to write the value into Kea's file first if one is. The same reload replaced a running value by another one where Kea's file has a value at that place (another program had changed it in the running Kea only); that is refused too, and the sentence says how to keep either of the two.
- **Turning investigation logging on no longer ends a subnet or an option that another program gave Kea over its API.** Where that program wrote no file, only the running Kea had the change. Jen refused the turn-on, but only until somebody opened one of its pages that read Kea's configuration (Edit Subnet, for example): Jen then put the running configuration in Config history as "changed outside Jen", took that row for its own last word, and the next turn-on made Kea read its file. The line said "investigation logging on" and the subnet was gone, on kea-dhcp4 and on kea-dhcp6. After the questions of 7.4.3, which decide as they did, Jen now asks whether the running Kea has something its file does not hold, whatever Config history says. Setting up or removing Kea's own control socket on a Live API server writes the file and restarts Kea, and asks the same where a restore can keep what Kea runs. Right before the reload Jen asks once more whether that is still so. What Kea fills in by itself, gives a subnet from the scope above or writes in another form is no difference; Jen knows these from real Kea 3.0.5, 3.2.1 and 3.3.4. Of files that hold one of Kea's settings each, and that Kea had just read, between 1 and 5 in 100 still meet the box, mostly for `relay-supplied-options`, a `dhcp-queue-control` that Kea turns off by itself, or an empty `sender-ip`; the box is right to tick there. Limit: the comparison is an additional question; where it does not see a difference the turn-on goes on as it did in 7.4.3. Known are three things. `csv-format` of an option that has no value: Kea then sends a client the same, or does not take the file and goes on with what it runs. The order of a list, for example of two client classes that another program swapped: after the reload they are in the file's order again. And what the file has and the running Kea lacks, for example a class another program deleted: it comes back with the reload.
- **Rotate Kea CA no longer ends what another program gave Kea over its API.** The rotation restarts Kea, and Kea then runs its file. A subnet that only the running Kea had was gone, and the line said "Kea CA rotated" (real kea-dhcp4 and kea-dhcp6). Jen now compares every Live API server with its file before it issues anything, and refuses the whole rotation where a running Kea has what its file does not hold, naming the places. An edit of the file that Kea has not read is loaded by the rotation's restart, as before; where it takes the place of something Kea runs, that is named too. One box lets a superadmin go on. `docs/troubleshooting.md` has the words under "Rotate refused".
- **The switch from Live API to File over SSH names what only the running Kea has.** It used to switch without a word where Kea's file was the one Jen had last had it write, and the next save restarted Kea on that file. It now stops and names the places, as it did for an edit Kea had not read.
- **A sentence about Kea's configuration never shows a value below a hook's parameters, an `http-headers` or a `user-context`.** An authorization header or a hook's key could be read there by an administrator; only the place is named now.
- **The question before Restart Kea says what a restart ends:** a change another program made over Kea's API and did not write to the file.
- **An older copy of Kea's file put in its place with its old time no longer costs a value, for most ways of putting it there.** `cp -p`, `rsync -a`, a file out of a `tar` moved into place, `touch -d`, a hard link and a rename keep or set back the time a file had. When Kea's file was replaced so and Kea was not restarted, Jen took the copy for the file Kea had started from, and the next change over Live API erased bytes that the running Kea served and the copy did not have. Helper build 28 also says when the file itself was last touched in any way, which none of these sets back, and the change is refused until Kea is restarted. What is not seen by the time: another directory moved into the place of `/etc/kea`, or an older file or directory mounted over it (`mount --bind`), because neither touches the file. The change is refused there too where that file says something Kea does not run, or where Kea runs a subnet, an option or a class the file does not have; else bytes Kea does not report are erased, as before. Restart Kea on that host after doing that. A `chown` or `chmod` of the file alone does the same on a server that shows an option with no value; an upgrade of ISC's Kea packages does not touch the file.
- **Two locks that only a restart of Kea ended are gone.** When Kea did not take the reload that turns investigation logging on, Jen put Kea's file back and every later change was refused with "the daemon has not loaded that edit". And with Kea's file written less than a second before Kea started, a healthy server was refused every change until Kea was restarted once more (8 of 9 on real Kea with 7.4.3; needs helper build 28).
- **A change says when Jen could not read Kea's file back.** With SSH failing in the moment after a change over Live API, the change said success and nothing else, and every later change was refused with "the daemon has not loaded that edit" although nobody had edited anything. The refusal is still there until Kea restarts; the change that causes it now says what the next one will ask and what to do.
- **A refusal whose way out did not work names the one that does.** On a Kea host whose clock was set back, "restart Kea" did not end the refusal, because Kea's file had a time ahead of the clock too. The sentence now says to write the file again as it is first (`sudo touch`). And "Update the helper" is said only where the host's helper is too old.
- **The switch to Live API says what to do when a restart does not help.** Where Kea's file has an entry Kea does not report the way the file has it (`only-in-additional-list: false`), the switch said the file "carries a configuration the daemon is not running - restart Kea first", and no restart ended that. It now says when a restart is the answer and when the box beside it is, and what the box does: Kea writes what it runs over the file.
- **A file that could not be read is no longer called "not found".** On File over SSH, a failed SSH connection during a change read "kea-dhcp4.conf not found on this server". It now says that the config could not be read, and why.
- **A session of investigation logging no longer leaves a Live API server refusing changes.** Two things did that. The reload at the end of a session made Jen's record of the last change useless, so a server with such an option was refused until Kea restarted; Jen now records that reload, whether Jen ended the session or the Kea host's timer did at the deadline. Which configuration of Kea's the reload was is said by the one who made it: helper build 28 asks Kea right after the host's reload and keeps the answer in its record. Kea's `status-get` counts whole seconds, so it also keeps the time, in microseconds, at which Kea last set a statistic that it sets at every configuration it takes, and Jen believes the record only while that time stands. The helper names the reload only when Kea's log shows exactly one configuration since it sent the reload, so another program's configuration, before or after, is never taken for the host's reload. A Kea that logs to stdout (ISC's packaged configuration does) or to syslog only, or at a level above INFO, gets no such record, because its log cannot be counted. The helper then says that nobody knows whose the last configuration is, and Jen records only that Kea has read its file. That is enough for a server that shows every option with its value: on real Kea 3.0.5 and 3.2.1 with that logger the next change went in 40 of 40 sessions. A server that shows an option with no value is refused after such a session until Kea is restarted, as in 7.4.3 (20 of 20, and the refusal names the restart). A `kea-dhcp4` logger that writes INFO to a file with `flush` true lifts that (the change went in 20 of 20). With a helper before build 28 Jen records nothing, and the refusal says to update it. And an older check refused EVERY Live API server after a session: the Kea host writes the file and reloads Kea at once, the file's time is answered rounded up and Kea counts whole seconds, so the file read as written one second after the load of it, and the next change was refused with "the daemon has not loaded that edit". On real Kea 7.4.3 did this in 7 of 8 sessions on a server with no such option at all. Jen now records which file it read in the daemon right after a reload that logging caused, and does not ask the time for exactly that file while Kea has taken nothing since. Where the Kea host had to RESTART Kea to end the session, the file is read as after any restart. **While logging is on** the same record lets a server that shows every option with its value take changes (20 of 20 on real Kea 3.0.5 and 3.2.1). The reload that turns logging on is one Jen makes over the API, where no log of Kea's can be read, so nobody can say that no other program's configuration came right after it. Jen records that Kea has read its file and does not vouch for the rest: a server that shows an option with no value is refused until the session ends or Kea is restarted, and so is turning logging on again to make the session longer. On real Kea the change was refused and the value kept in 40 of 40 sessions, and in 180 of 180 in which another program sent raw bytes between 0 milliseconds and one second after that reload. A restart of Kea in the middle of a session does not end it: Kea's file has it on, Kea starts at DEBUG again, changes go, and the session still ends at its time. The refusal says that.
- **The switch back to File over SSH says that a reload ends such a value too,** not only a restart: the next save on File over SSH, and turning investigation logging on, both make Kea read its file again.
- **What Jen cannot see: a `comment` written on an option itself.** Kea takes a `comment` in an entry of `option-data` and does not give it back over its API (Kea 3.0.5, 3.2.1 and 3.3.4, IPv4 and IPv6), so the first change over Live API leaves it out of Kea's file. No client gets anything else for it. A note in the entry's `user-context` is given back and stays.
- **What Jen still cannot tell, and says so in the registry (CFG-017).** A configuration that some program beside Jen gives Kea in the same second as Jen's own change, or between Jen's change and the question that follows it, is taken for Jen's. On real Kea that lost a value in 38 of 204 tries made on purpose inside that window; outside it, 166 of 166 were refused. 7.4.3 lost the value in 16 of 16. The two reloads of investigation logging are not open to this: Jen vouches for the one that ends a session only where Kea's log shows it alone, and for the one that turns logging on never. What the turn-on's reload itself would end is asked twice, the second time as the last thing before it; a change that another program makes between that answer and the reload, a few thousandths of a second, still ends. A reload of Kea's file by hand leaves nobody knowing until Kea restarts. Where the Kea host's own timer ended a session of investigation logging, Jen learns of it at its next look at the host, at most about a minute later: a change in between is refused with "the daemon has not loaded that edit", and goes a minute later. The **Restart Kea** button does not look for a change that is in no file; its question only says that such a change ends.

### The Install button on a Kea host, and the installer

- **The Install button for a Kea daemon no longer asks apt for a package of the wrong family.** On a host that runs ISC's packages, 7.4.3 asked apt for the distribution's `kea-dhcp6-server`. On Ubuntu 22.04 and 24.04 apt gave up. On Ubuntu 26.04 apt removed `isc-kea-dhcp4` and `isc-kea-common` to make room, DHCP stopped on that host, and Jen reported the install as done. Helper build 28 asks dpkg what the host runs, asks for the package of that family at the version the host runs, asks apt for a dry run first, and installs only where apt would remove nothing and change no installed package; the install line itself cannot remove. A daemon that is already there is left alone, and the daemons that run keep running as the same processes. A `kea-dhcpX.conf` that is on the host stays as it is, also where the host's own dpkg settings say `force-confnew` (7.4.3 replaced it there). Where that file was deleted, dpkg does not put it back, and the answer says that the daemon does not run until there is one. The installer keeps the configuration files of its own machine in the same way: where a file of MariaDB's was there before the package, an unattended 7.4.3 stopped at dpkg's question and left MariaDB half installed. Jen does not send the install to a helper older than build 28: the line of that host says so and names where to update it. A host with no helper, on the legacy grant, runs the helper's own text and gets the same answer. Run on Ubuntu 22.04, 24.04 and 26.04 beside ISC's Kea and beside the distribution's: 96 cells, in every one the exact version, nothing removed, the same process ids and a client still answered.
- **"Is the daemon installed" is dpkg's answer and the file's.** 7.4.3 looked for the program on the SSH user's path. ISC's packages install it readable by Kea's own group only, so on Ubuntu 24.04 and 26.04 an installed ISC daemon read as missing and the page offered to install it.
- **The installer no longer calls a MariaDB that was removed "already installed".** After `apt-get remove mariadb-server` on Ubuntu 24.04 or 26.04 the installer of 7.4.3 waited 30 seconds for a service that was not there. It now reads dpkg's own status and installs MariaDB again, on the data that was there. Where a database server on the machine does not let root in over its socket, the installer says so at once and prints the SQL to run. Where a user with Jen's user name is already on the server with another password, it says so and prints the `ALTER USER` line; an unattended run of 7.4.3 created the database again and again there and never ended. A stopped installer no longer leaves `/tmp/jen-apt-guard.*` behind. On a database server that does not use utf8mb4 by itself the installer stopped at error 1366 with no word on what to do; it now says how to make Jen's database again. A first install that stopped at the database, for this or another reason, can be started again: it finishes as a first install, with the admin password you give it. Until 7.4.3 that second run could end with an error about a duplicate `admin`, and the password you gave did not sign in.
- **Where apt refuses an update's package because it would have to remove one,** `docs/troubleshooting.md` now has apt's sentence and the one command that names the package. The Updates page itself does not name it yet.

### Imports into more than one server

An import is written to every Kea server that takes changes, so before anything is written Jen checks that the servers would end up serving the clients of the imported subnets the same. Two things were wrong with that check in 7.4.3, in opposite directions.

- **It refused servers that were in order.** Kea takes an option by its name alone and answers it with its code; Jen knew a code only for the options on its own pages. A hand-typed file with `root-path` or `v4-captive-portal` by name beside a server whose configuration Kea had written by code was refused as two different options, and the sentence said "not set" of a value that was set. This was new in 7.4.3 and met 66 of 89 IPv4 and 18 of 35 IPv6 standard options tried. Jen now carries Kea's own table of standard option names (every name of it was given alone to real Kea 3.0, 3.2 and 3.3 servers, and the code each answered is the table's), and one function answers what a name means for the whole product. The check also compares each configuration as Kea reads it and no longer as it is typed: one value written as text and as hex, the spellings of hex, a class test with more or fewer blanks, a class lifetime with or without its bounds, a relay written at a shared network beside the same relay repeated in its subnets, an IPv6 address in capitals, a number written in hex, and Kea's older `ddns-use-conflict-resolution` beside `ddns-conflict-resolution-mode` are each one configuration. A few spellings are left and are named in the guide, the options `v4-dnr` and `v6-dnr` first among them: those are compared as written, so write them one way on every server.
- **It took servers that then answered differently.** It compared what the file brought. A client class the file did not bring, which gave an option or a lifetime or guarded the shared network on one server only, a second subnet of the same shared network that only one server had, or `host-reservation-identifiers` that made one server ignore the reservation the import had just written, were not looked at. Jen now compares every client class and their order, every subnet of each shared network the import touches, and the server-wide settings that decide what a client is given, whether or not the file brings them. The reservations of the global level are compared where a compared subnet uses them, and also where a server has `early-global-reservations-lookup` on, because Kea then gives a client the classes of its global reservation in every subnet. The list of what it compares is held against Kea's own grammar for 3.0, 3.2 and 3.3, so that a setting cannot drop out unnoticed. What it does not compare is one list, printed on the review page and in the guides. Every option definition of your own is now compared, at the top level and in each client class, whether or not anything uses it. With `option[my-id].exists` in a class, and `my-id` as code 224 on one server and 225 on the next, 7.4.3 took the import and the class matched on one server only. And a definition nothing names still decides which packets Kea answers: with option 126 defined as a 16-bit number on one server only, that server stays silent to a client that sends one byte of it, and the next one answers. The cost: two servers that differ in a definition neither of them uses are refused too, until the definitions are made the same. Servers that are kept alike, which is what Jen assumes, see no change.
- **What an operator sees.** An import that 7.4.3 refused over a name or a spelling now goes through. An import into servers that really differ in a class, a neighboring subnet or such a setting is now refused where 7.4.3 wrote it, with the thing named, each server's value, and both ways out in the sentence: make it the same on those servers and preview again, or set one server's Write mode to Read-only, preview again, and bring that server in line later. One refusal is as it was: a setting written at a shared network on one server and only in each of its subnets on the next is still named as a difference; write it at one level.
- **Two smaller effects of the one answer to what a name means.** On the Options page an option that a file holds by a standard name alone can now be removed (it answered "not found"), and Explain and the configuration check show such an option once instead of twice where a subnet overrides it.

### A save keeps what the page does not show

- **Saving Edit Subnet no longer erases what an IPv4 address pool holds besides its range.** Kea takes more on a pool than its range: options (a boot file, a router), the client classes that may use it, its id, notes. The page shows the ranges only, and every save of it, even one that changed the lease lifetime alone, wrote the pools again from the ranges, so the rest was gone and the line said success. This is as old as the page (1.0.0), over Live API and over SSH alike. The IPv6 page did the same with every save until 7.4.0, and since then with a changed first pool and with a delegated-prefix pool whose prefix or length was changed. A pool now keeps everything but the range that was changed, on real Kea 3.0.5, 3.2.1 and 3.3.4. **The update does not put back what an earlier save took.** See item 9 of the upgrade notes for how to look.
- **Setting an IPv4 option keeps the rest of its entry.** The Options page wrote the whole entry again (since 5.18.0), which dropped `always-send`, `never-send` and a note, with success reported: a client that does not ask for the option no longer got it, and an option set never to be sent was sent. The IPv6 half kept them.
- **Editing a reservation keeps its DNS option as it is unless the DNS field was changed.** The edit wrote the option again, which dropped the same flags. Where Kea's hosts database holds the option as bytes (`csv-format` false), the form draws an empty field, and changing the host name alone removed the option with "Reservation updated": the client got no DNS server from its reservation any more. In Kea's configuration file nothing was lost, but such a reservation could not be saved at all. Both save now, and the option stays. IPv6 was not affected.
- **An Edit Subnet page that was open during the update cannot turn one class's DNS server into everyone's.** The page of 7.4.3 drew the DNS server that Kea gives to one client class as if it were the subnet's. Posted to 7.4.4 as it was, it would have added that server for every client. Such a save is refused with "This page was opened before Jen was updated; reload it and try again."
- **With two Kea servers, a save of the IPv4 Edit Subnet page no longer brings the second server in line with the first.** The page shows one server. Until 7.4.3 a save wrote every field of it to every server, so a lease time or a DNS server that only one of them had was made equal, unseen, by a save of something else. Now only the fields you change are written, to every server, as the IPv6 page does since 7.4.0. To give two servers one value on purpose, change that field to the value you want and save. If the page shows the value you want already (it is the second server that differs), change it to another value, save, then change it back and save.
- **The same for DDNS Naming, the client class form and a reservation kept in Kea's file, IPv4 and IPv6.** A save of DDNS Naming with nothing changed wrote every field of the server the page shows to the second one, with success: where that one had DNS updates on and the first had not, they were turned off (IPv4 since 5.23.0, IPv6 since 7.4.0). A next server typed on the class form also gave the second server the first one's expression and took its boot file name out (since 5.19.0 and 7.4.0). A new host name for a reservation in Kea's file replaced the second server's options and classes of that reservation (since 7.3.0 and 7.4.0). These forms now write only what you change, to every server, and say "nothing to change" of a server that has it already, which is then not restarted. A server that has no class of that name still gets the whole class with your change.
- **DDNS Naming and the class form refuse a page that is no longer true.** A tab opened before somebody else changed Kea's configuration put the older values back with success, on one server too. Like Edit Subnet, both now carry the state of each server's configuration as the page was opened, and a save over a newer one is refused with nothing written: reload and make the change again. A page of one of them, or of the IPv4 Edit Subnet, that was open during the update cannot say what it showed: its save is taken where the servers hold the same in every field of the form, and refused with "This page was opened before Jen was updated; reload it and try again." where they do not.
- **The pages say what they cannot show.** Under a pool that holds more than its range, both Edit Subnet pages say what it is ("This pool also holds: 2 options, client class phones."), and that removing a delegated-prefix pool takes those with it. The reservation form says when a reservation has a DNS servers option the form cannot show, or one for the clients of a class. The Options pages mark an option that is always sent or never sent. All of it is text to read; nothing new can be set.
- **Setting a Kea control socket keeps its other API users.** The form (Settings → Kea) has one user name and one password, and saving it wrote the whole list of users again: a second program with a user of its own, a user kept in files, the realm and the socket's `http-headers` were gone, and that program was answered 401. The user you type is added, or gets the password you type; the others stay. Where the socket has a user whose name is in a file (`user-file`, or `password-file` alone), Jen cannot tell whether that is the one you type, and Kea lets one name in with either of two passwords; so it changes nothing, issues no certificate, and says what to do. To take a user out, edit Kea's file.
- **The Reservations list keeps one order.** Sorted by subnet, reservations of one subnet came in whatever order the database chose, and it could choose another at the next read, so one could show on two pages of the list and another on none. They come by address now.
- **The same in the smaller places.** Saving an IPv4 client class keeps its comment and its notes. Saving a DDNS domain or a TSIG key again keeps its notes, a DNS server's own `key-name` and the key's `digest-bits`. A subnet whose first pool Kea answers as a prefix (`10.0.1.128/25`) can be saved again: the IPv4 page refused its own field there.
- **A letter such as é in Kea's file is no longer changed by a save of something else.** Kea keeps text as bytes. Where somebody had typed an é into the file as it is (two bytes), Jen on File over SSH read one character and wrote `\u00e9`, which Kea reads as one byte. So any save changed every such text in the file: an option's value, a note, a class name. Where it stood in the password of the lease or hosts database, Kea could not log in any more and did not start, and Jen's own way back wrote the same wrong password again. A file with a € in it could not be saved at all. Jen now reads the file byte for byte, and what Kea holds stays what it was. Seen on Kea 3.0.5, 3.2.1 and 3.3.4, IPv4 and IPv6, with the helper and without it. A file that already spells such a byte `\u00e9` was never changed. This is as old as saving over SSH. Jen's pages show one character for each byte, so an é that is two bytes in Kea's file reads as Ã© there; leave it as it is and it stays what it was.
- **On a host with an older helper such a save is refused, with nothing written.** Helper build 27 and earlier give Jen the changed text. The sentence names the place in the file and says to press **Update helper**. It is refused as well where the file spells the byte `\u00e9`, which was safe, because from that helper's answer the two look alike. Turning investigation logging on is refused there too, because it writes the file: with an é in the lease database's password, Jen said the log level was put back, and Kea did not start at its next restart. Turning logging off is never refused.
- **A restore of an old revision says what it may hold.** Where a revision in Config history has such a character, its page says that one taken before 7.4.4 may not hold what Kea held. And where Kea does not start after a restore, the message names the command that puts back the file as it was just before it.
- **A € or an emoji typed into a form gets a reason.** Kea takes no character above U+00FF in its configuration. Its refusal is now followed by that, and by the place.

### Classes and pools that Kea's file spells another way

- **Attaching a second class no longer takes the first one away.** Kea's file may name the class that guards an IPv4 subnet, pool or shared network with the older key `client-class`, which holds one name. Attaching another class on the class page wrote over it, said success, and the first class's clients got no address from there any more (since 5.19.0; seen on File over SSH, because Kea's API answers the newer key). Jen now writes both names under the newer key, `client-classes`, and takes the older one out. The same for detaching, for the "additional" classes and for the box "only in additional list" of a class: Jen reads both names of a key and writes the newer one, which Kea 3.0, 3.2 and 3.3 all take. IPv6 did so since 7.4.0. What you do not change keeps its spelling.
- **The same for every other key Kea renamed.** Kea reads a file under the older names and runs the newer ones, so on File over SSH the page and the daemon could disagree:
  - `ddns-use-conflict-resolution` (IPv4): DDNS Naming showed "Check with DHCID" where the file said `false` and Kea ran `no-check-with-dhcid`, and every save was refused, because the newer key was written beside the older one (since 5.23.0). The page shows what Kea runs, and a save of the mode takes the older key out. IPv6 did so since 7.4.0.
  - `require-client-classes` beside the newer `client-classes` (IPv4): detaching an additional class said "detached" and left it in the file, and attaching one was refused by Kea (since 5.19.0).
  - `output_options` of a logger: the Kea logging card and the Config Doctor saw no log file where the file named one, and a change on the card was refused by Kea.
  - `control-socket`: a new file made by Author Kea Config with Jen's connection through the Control Agent held it, and Kea 3.3 refuses that. It holds `control-sockets` now, which every Kea 3 takes.
  - Two texts of one configuration that differ in such a name alone are the same configuration now in a client's history of changes.
- **When Kea refuses a configuration, Jen says why.** Of a file that Kea could not parse, a key written twice for one, the page said "config validation failed ... Error:" and nothing after it. Jen looked for the word "Error", and Kea says these with "Syntax check failed with:". The last lines Kea wrote are shown now. The Kea host's helper sends them, so update the helper (Settings → Kea) to see them; on a host without the helper it works at once.
- **Kea's reason for a refusal no longer carries a value of the configuration.** Kea quotes what it does not take: a user name, a database setting, a file path and, in some refusals, a password. Jen showed that as Kea wrote it, on the page where the change was made and in the preview of Author Kea Config. It now writes `[not shown]` in its place and keeps the reason and the position. Names of settings stay. It hides the option, subnet, class or library Kea names as well, and the line and column are those of the temporary file Jen gave Kea, which can differ from yours: to find the place, look at what you just changed. Over SSH this needs no newer helper on the Kea host: Jen takes the values out of an older helper's answer as well.
- **The DNS servers and the router of a subnet can be removed.** The Edit Subnet page changes nothing when their field is emptied, and the Options page refused to delete them there ("managed by the Edit Subnet form"), so only Kea's file was left (IPv4 since 5.18.0, IPv6 since 7.4.0). **Delete** on the Options page takes them out of the subnet now, for IPv4 (router and DNS servers) and IPv6 (DNS servers); its clients then get the value of the shared network or the global one, or none. They are still set on the Edit Subnet page, which says under the field, and in its preview, that an empty field changes nothing and where to remove the option.
- **The Options page and the class page find a pool however the file spells it.** A pool written `10.77.0.100 - 10.77.0.150`, with blanks, is `10.77.0.100-10.77.0.150` in Kea's answer, and a range that is a prefix is answered as one. On File over SSH a change of such an IPv4 pool answered "not found", or "is not set" of an option that is set, and nothing was written (options since 5.18.0, classes since 5.19.0). Pools are compared by their range now, and the subnets of the importers, of the drift check and of the setup wizard by their prefix.
- **"New class" with a name that exists is refused,** with `A class named "phones" already exists: edit it instead.`, as for IPv6. For IPv4 it replaced the class (since 5.19.0): its test was written over, and its `next-server`, `server-hostname` and `boot-file-name` were gone where the form had those fields empty.

### Sub-options

- **Setting, changing or removing an IPv4 option no longer touches a sub-option that has the same number.** Kea names an option by its option space and its code; the Options page (since 5.18.0), the Routers and DNS Servers fields of Edit Subnet and the DNS field of a reservation looked at the code alone, so setting DNS servers (6) where the PXE layout holds sub-option 6 wrote over the sub-option, and a reservation's edit dropped it, with success reported; now both stay, for IPv6 too, and a sub-option's row on the Options page names its option space and is the only thing its Delete removes.
- **A value that Kea's file gives to the clients of named classes only is never changed by Jen's pages.** Kea's file may hold an option twice, once with `client-classes` and once for every client; Jen has no field for the first, took it for the option itself, and a set wrote over it and dropped its classes with success reported (since 5.18.0; the class lost its own DNS server), and so did Edit Subnet and a reservation's edit. A set now changes the value for every client, or adds one beside the class's, which Kea keeps sending to the class whatever the order (measured on Kea 3.0.5, 3.2.1 and 3.3.4), and the Options page shows the class's value as a row of its own with no button.
- **A tab that was open during the update cannot change the wrong option.** The Options page now says which option space it means. A page drawn before the update cannot, and its Set and its Delete are refused where the level holds that number for named classes only or in another option space, alone or beside the option itself, with "This page was opened before Jen was updated; reload it and try again."

### Kea 3.2 and credentials in clear text

An older gap, not one of 7.4. "Set up direct socket" (since 5.29.0), the starter configuration in direct mode and the TSIG key form (since 5.23.0) write a user name, a password or a TSIG secret into Kea's configuration. Kea 3.0 runs that without a word. Kea refuses it from 3.1.0 on, and 3.2.0 is the first stable release that does: when it starts, at `-t`, and over its API. On such a server the forms were refused and nothing was changed. The harm was the other way round: the admin guide's own plan for the upgrade to 3.2 told a Kea 3.0 site to set up a direct socket for every daemon and then to upgrade, and the readiness group had no check of it, so DHCP stopped at the upgrade. In 7.4.4:

- The readiness group has a sixth check, **No credentials in clear text**. It fails for each daemon whose configuration holds one, or that has an `http` control socket with no authentication. It asks the running daemon, and when an admin presses Refresh it reads Kea's file over SSH, which is what a daemon that is down is judged by. A daemon that could be read neither way is "Not checked", and then nothing on the Health Center, the dashboard or the API says ready. The row says ok only of the daemons it read, by name. A kea-dhcp-ddns that Jen was never told about is named as not looked at, until a Refresh finds its file or finds none.
- The forms say it before the save, by the version of Kea on that server, and Kea's refusal is followed by the way out wherever Jen shows it.
- The guide has the steps that put the credentials into files on the Kea host, and its by-hand examples, which used the refused form, are corrected. The steps were run as printed on Kea 3.0.5, 3.2.1 and 3.3.4 under ISC's own units, and so was the upgrade of a host from ISC's 3.0.5 packages to 3.2.1, with the step and without it.
- "Remove the direct socket and set it up again" is no longer said where it leads nowhere. On Kea 3.2 and later the form cannot put a removed socket back, and Jen loses its way to the daemon (DHCP goes on). Jen's messages name the by-hand steps there, the question before Remove says what it ends, and the guide has a new section, "Changing a socket by hand": another port, another address, a certificate from Jen's own CA. Its steps were run as printed on Kea 3.0.5, 3.2.1 and 3.3.4.
- Jen works with a socket whose credentials are in files: File over SSH, the readiness check and Live API.

What 7.4.4 does not do: Jen does not write these files. On Kea 3.2 and later a direct socket or a TSIG key is still added by hand, and the password of such a socket is changed in its file on the Kea host.

### The notes and the guides, corrected

- The notes of 7.4.3 said the usual PXE layout, option 43 with sub-options at its own level, "needs nothing". It is the layout in which 7.4.3 could erase a value. The sentence is marked as corrected in the 7.4.3 entry below and in `docs/upgrading.md`.
- `docs/upgrading.md` said of investigation logging on a Live API server in 7.4.3: "Nothing is lost by the refusal." The reload itself could end a value that is in no file. Marked as corrected there.
- `docs/troubleshooting.md`: the way back for a host an earlier Install broke; what an installer of 7.4.2 or earlier left behind and what a later install does there; the refusals of Install; the sub-option layout and its way out; the refusal of a turn-on of logging; what Jen compares in an import and what it does not.

### Tests and CI

- The option rules were attacked by a reader who had not written them, on real Kea in three versions, before this entry was written: the reader found a way a record of Kea's start outlived a restart inside a container, and that is the start second above.
- `tests/test_q291_o_witness.py` (the option rules and the file rule), `tests/test_q291_u_install_package.py` and `tests/test_q291_u_installer.py` (apt's own answers recorded on 22.04, 24.04 and 26.04 as vectors), and the `tests/test_q291_i_*.py` files (the import check, built from Kea's grammar and never from Jen's own tables, and sub-options).
- The Kea compatibility workflow has a job `install-beside-isc` (Install beside ISC's packages on bare Ubuntu images), and its write step runs `tests/kea_compat/test_q291_standard_options.py`: every standard option name given alone to the daemon of the leg, and the code it answers compared with Jen's table.
- `tests/test_q291_p_kept_keys.py` runs every function that edits a Kea configuration over one in which every object carries keys that no form has, and names each key that goes. A function added without such a row fails it. The rule is CFG-020 of the registry.
- `tests/test_q291_s_clear_credentials.py` holds the credential reading to what the three daemons of three Kea versions answered, and `tests/kea_compat/test_q291_clear_credentials.py` gives what Jen's form writes to the daemon of each leg. The rule is CFG-026 of the registry.
- The registry (`docs/SAFETY_INVARIANTS.md`) has new entries, HOST-004 (an install on a Kea host removes and changes nothing), CFG-019 (an option entry is its option space and its code) and CFG-020 (a save keeps every key it was not asked to change), and these say what changed here: CFG-004, CFG-017, IMPORT-001, INSTALL-001, INSTALL-002, INV-016.

## [7.4.3] - 2026-12-30

*A PATCH to 7.4.2 on the **stable** channel (both channels are offered it). It takes every row the executing pass on 7.4.2 left open, and the issues found while fixing them. Two of them could lose something: the first change after updating to 7.4.2 could erase an option value from a running Kea on Live API, and the installer could remove a MySQL server to install MariaDB. It adds no migration, no configuration setting, no helper build and no sudoers line. No plugin is released with it. One server may need a step: a Live API server that shows an option with no value takes its next change only after Kea has been restarted once (below).*

### What an operator does or notices on the upgrade

- **If you run 7.4.0 or 7.4.1 with a server on Live API, update to 7.4.3 and not to 7.4.2.** On 7.4.2 the first change to such a server could erase an option value that 7.4.0 had saved over Live API, and the line said the change succeeded. 7.4.3 refuses that change, sends nothing and says why.
- **A Live API server that shows an option with no value may refuse its next change until Kea is restarted once.** Kea answers the same for an option that has no value and for one whose bytes it does not report. Jen can tell the two apart only when it knows the last configuration the running Kea took: its own, or the file Kea started from. After the update it knows neither, so it refuses, sends nothing, and says so. Restart Kea on that host once and the server takes changes again. Deleting the option on the Options page also ends it, and so does saving it again there where Jen can save it (option 43). A server with no such option is not affected. *(Corrected in 7.4.4: this entry also said the usual PXE layout, where option 43 has sub-options at its own level, is not affected. It is the layout in which 7.4.3 could still erase a value; see 7.4.4.)*
- **A restart of Kea ends a value that is in no file.** A value that 7.4.0 saved over Live API for an option Kea does not report was never written to Kea's file. It is served until Kea restarts. Jen now says so wherever it sends you to a restart, a reload or File over SSH. If you need the value, write it down first and put it in Kea's file.
- **The installer no longer removes a MySQL server.** See "The installer" below. If an installer of 7.4.2 or earlier did this to you, nothing was deleted: `docs/troubleshooting.md` has the way back.
- **Some imports into two or more servers that 7.4.2 took are now refused,** with nothing written, because the servers would serve the imported subnets differently. Some that 7.4.2 refused are now taken. See "Imports" below.
- **"Enable IPv6" works on Kea hosts installed from ISC's packages.** "Disable IPv6" now asks first.
- **No helper update.** The Kea host helper is still build 27.

### Live API and option values Kea does not report

- **A file Kea wrote is no longer taken as proof that an option has no value (PN).** 7.4.2 looked in Kea's file to tell an option with no value from one whose bytes Kea does not report. But a switch to Live API has Kea write that file from its own answer, which says "" for both. So the file of a server that 7.4.0 or 7.4.1 switched said "no value" for a value the running Kea was serving, and the next change sent it back as nothing. Jen now asks what the running Kea last took. It allows a change when that was Jen's own configuration, which it recorded, or when Kea started from its file and has taken nothing since. In every other case it refuses with nothing sent. Measured on Kea 3.0.5, 3.2.1 and 3.3.4, kea-dhcp4 and kea-dhcp6, from states that 7.4.0 and 7.4.1 made with their own pages: 7.4.2 erased the value, 7.4.3 sent nothing and the client kept it.
- **A change another program made is not written over (PT).** Where another tool gave Kea a configuration over its API, or the file was emptied by hand, 7.4.2 could erase a value and report success. 7.4.3 refuses the next change until Kea has restarted from its file.
- **What Jen cannot see.** Three cases remain, and the safety registry lists them (CFG-017): another program that sets a configuration while Jen's own change is under way or within three seconds of its answer; one that sets a configuration within ten seconds of Kea's start, which a change or a switch to Live API made after it then takes for that start; and a reload of Kea's file, which leaves Jen unable to tell until Kea is restarted. Turning investigation logging on or off is such a reload: on a server that shows an option with no value, restart Kea afterward before the next change over Live API.
- **The box that leaves a value out is for exactly what the card showed (PI).** Where finishing a waiting change would drop a value Kea does not report, the Write mode card names every place, a reservation by its own identifier. The box is tied to that change, that daemon, that act and those places. If anything differs when you press the button, nothing is sent and the card is to be read again. The audit log names every place.
- **A switch of write mode that is going to be refused sends nothing first (PU).** It asks every one of its own questions before it settles or ends a waiting change. If Kea refuses something afterward, the line says what had already been sent, and the audit log records it whether or not the switch came about.
- **Settling a change asks the file before it sends (QC).** A file that would stop the write now stops the whole settlement, with nothing sent to Kea.
- **The first change after a switch to Live API is not refused** for a server with an option that has no value: Jen records what the daemon started from before Kea rewrites its file.
- **A switch to File over SSH says when a value may exist only in the running Kea (PV),** and what to do before the next restart: save it again where Jen can, write it down where Jen cannot. Where there is more than one such value, the advice to switch says that the first save restarts Kea.
- **Where Jen suggests a restart or a reload, it says what that ends.**
- **A restore on a server changed over SSH no longer empties such an option (PW).** A revision Jen took from Kea's answer says "" for it, and the restore wrote that over the file. Jen now reads the file first, keeps the bytes it has and says which it kept. If the file cannot be read, nothing is written. Measured on the three Kea versions.
- A Read-only server is no longer told to use the Options page. The box beside *Settle it now* comes before the button. A switch that ended a waiting change no longer records its box as ignored (QA).

### The installer and the updater

- **The installer never removes a database server (PK).** On a machine that already ran MySQL, where the installer could not log in to it, answering `y` to "Install MariaDB on this machine" (or `JEN_DB_INSTALL_LOCAL=yes`) installed `mariadb-server`, and apt removed MySQL's server to make room. Whatever kept data there stopped, a Kea lease database for one. The installer now asks apt first. Where the answer would remove anything but MySQL's client packages, or cannot be read, it says what apt would remove and does not ask. apt itself is given the same rule for the real run. Measured on Ubuntu 22.04, 24.04 and 26.04 with a real kea-dhcp4 on that MySQL: nothing was removed and Kea kept serving. A MySQL that apt did not install is outside what apt can answer.
- **A machine with `mariadb` and no `mysql` command installs (QH).** MariaDB.org's packages without their recommended ones bring only `mariadb`, and the installer called a working database unreachable. It now uses whichever client is there, and says so when there is none.
- **The updater no longer lets apt remove a package (QM).** When Jen's updater installs `python3-venv`, or a plugin's OS package you asked for, it now passes `--no-remove`, so apt stops with its own message instead of removing something to make room. The update to this release is still run by the updater you already have. Kea hosts are not covered by this change.

### Imports into more than one server

- **The check before an import now compares what each server runs (PG, PH, PJ).** 7.4.2 compared what each configuration wrote down. It could take an import although the servers would serve an imported subnet differently, and it could refuse two files that meant the same. A timer, a lifetime and its bounds, a DDNS or host name setting, a boot field and the like are now compared by the value in force at the shared network and the subnet the import writes, wherever it is said.
- **Imports 7.4.2 took that are now refused, with nothing written:**
  - The servers' global settings or global options differ and an imported subnet takes them. The sentence names each value and the level it comes from. Make them agree, or set all but one server to Read-only.
  - The client classes the file brings stand in another order on one server (PP). Kea tries classes in order. Put them in one order in the `client-classes` list of each server's configuration file and restart Kea there.
  - `user-context` differs on a class, shared network, subnet, pool or reservation the import writes (PO). Hook libraries read it. `comment` is not compared.
  - An option held as bytes that Kea does not report on one server and that can be read on another.
  - Three or more servers where one pair differs, whatever order they are listed in (PQ).
  - A server that does not answer `version-get` while a setting is left unstated on it. Check it in Settings, Kea, and preview again.
  - A text option that differs by a carriage return, a no-break space or another such character at its end, at its start or after a comma (QN). Kea sends it, and 7.4.2 did not see it. The sentence writes the character out.
- **Imports 7.4.2 refused that are now taken:** a configuration typed by hand beside the same one as Kea writes it out (timers in a shared network, global minimum and maximum lifetimes, an option definition with `array` false), in either write mode.
- **One refusal is stricter than the effect.** A shared network's value from the global level is compared even where every subnet the file brings sets its own. The looser rule let real differences through.
- **Not compared, as before:** a subnet's or a shared network's `interface`. Two hosts can rightly name their interfaces differently.
- The refusal no longer prints a password that stands inside an address (PR). Live API no longer calls a configuration file different from its daemon because a minimum or maximum lifetime is set globally or on a shared network.

### IPv6 and the Kea hosts

- **"Enable IPv6" works on ISC's packages (PY).** It looked for `kea-dhcp6.conf` as the SSH user, who may not open `/etc/kea` there, and reported the file missing after "Disable IPv6" had stopped the daemon. Jen now asks through the Kea host helper, and says when it could not look at all. "Disable IPv6" asks before it stops the daemon on every server.
- **"Author a starting config" on ISC's packages (QJ).** ISC's Kea packages keep `/etc/kea` closed to everyone but Kea and root. Jen read the other daemon's file and the Control Agent's file as the SSH user, so on those hosts both looked absent: the form opened with no interfaces, lease database or hooks from the other daemon and with the default control socket, and the page did not say why. Jen now reads both files through the Kea host helper. A host without the helper is read as the SSH user, as before. When a file is there and Jen cannot open or parse it, the page names the file, and no longer says that no sibling config was found. Kea accepts comments in its files and this reader does not, so a file with comments is named and nothing is taken from it. ISC's stock files have comments.
- **The legacy path warnings (QK).** When the Kea host helper did not answer, Jen said it was using the legacy root `python3` path. On a host with no sudoers grant for that path this was not true. The three warnings (two messages and the banner at the top of the page) now say that Jen falls back to that path and that it works only where the grant exists.
- **A refused "Install helper" names the way out (QR).** Where there is no helper and no grant to install it through, the message now ends with the sudoers line to give the SSH user and the command that installs the helper by hand.

### Config history and the pages

- **The Updates card, Health and the Servers page agree about a waiting change (PZ):** when the record cannot be read, when IPv6 is switched off, when the notice was dismissed, when the server is gone, and who can settle it.
- **The Servers notice links a card only where the reader can settle there.** An admin is told that a superadmin settles it, and a kea-dhcp6 change with no kea-dhcp6 card says why.
- **A page says Kea restarts only when it does (QQ).** The subnet, class, shared network, option and DDNS naming pages follow each server's write mode: a change sent over Kea's API restarts nothing, and a page whose change goes to both kinds of server says which are restarted.
- **Config history says what a record is (PC, QP, QO).** A waiting change that a switch to File over SSH ended reads "ended", and one that a restore was placed over reads "superseded"; neither is called unreadable. A revision taken from Kea's API names, under its Download buttons, the values it holds no bytes of.
- A settlement that also has to say which servers were put back no longer runs its two sentences together (QT).
- With Kea not answering, "What the check found" on the Write mode card no longer says the file could not be read: the file is compared only after the running configuration was read, and the row says so (QU).
- Removing or saving an option Jen has no name for no longer prints its number twice ("code 82 (code 82)") (QV).
- A change refused because another program set a configuration just after Jen's own stays refused. Kea counts the time since its last change in whole seconds, so on a real Kea a second press, or the eighteenth, could be let through and erase the value (QW).
- A change whose answer from Kea reached Jen more than two seconds late (a slow link) no longer leaves every later change refused until Kea restarts: Jen records when the change went out as well as when the answer came (QZ).
- The switch to File over SSH said "Jen cannot save a value there" of options the Options page does save in that mode (82, and 56 on kea-dhcp6, measured). It now says to save the option again, to write each value down first where there is more than one, and names the file only where the page has no way (QX).
- Smaller sentences: the installer no longer ends with "Jen needs its own database" where only the database client was missing; a refusal no longer says "at each of those places" of one place; the box beside *Settle it now* says "in the file" only of the places the file has bytes at (QY).
- The restore question says whether Kea restarts (QA).
- What's new no longer opens with a stray asterisk (PA).

### The notes and the guides, corrected

- Four sentences of the 7.4.2 notes were wrong and are corrected in place, each marked "Corrected in 7.4.3" (PB, PX): that a Live API server "takes changes again", that a waiting change "can always be ended", "Look there before you update", and what a file written by a switch proves.
- `docs/troubleshooting.md` and `docs/admin-guide.md` (QD): what to do before making an option definition `binary`, which option numbers take no definition, what a client gets after option 43 is deleted, and when Jen can tell that an option has no value. Each was run on Kea 3.0.5, 3.2.1 and 3.3.4 before it was printed.
- `docs/troubleshooting.md` has a new section, "An installer of 7.4.2 or earlier removed your MySQL server", with the way back.

### Tests and CI

- The witness of what a daemon holds has a seeded walk that checks the guard against what the daemon truly holds, with two mutation checks (`tests/test_q290_o_witness.py`). The fakes of Kea now answer `status-get` from real commit moments, as Kea does.
- The seven mutations the pass found that turned no test red each have a test (PF), and so do the nine rules of the import check that no test held (PS).
- A new CI job, `installer-keeps-a-database-server`, runs the installer's check on Ubuntu 22.04, 24.04 and 26.04 images with `mysql-server` installed, and then forces the check past to show that apt's own hook stops the run.
- Safety registry: CFG-017 and CFG-018 rewritten, IMPORT-001 rewritten, INSTALL-001 widened to the updater, and INSTALL-002, INSTALL-003, HOST-002, HOST-003, KEASTORE-035, STORE-002 and FORM-003 added.

## [7.4.2] - 2026-12-28

*A PATCH to 7.4.1 on the **stable** channel (both channels are offered it). It takes the rows the executing pass on 7.4.1 left open that an operator can meet: a fresh install on Ubuntu 22.04, a Live API server that 7.4.1 could lock, and imports refused for two servers that would end the same. It adds no migration, no configuration setting, no helper build and no sudoers line. No plugin is released with it. Nothing needs a step.*

### What an operator does or notices on the upgrade

- **A fresh install on Ubuntu 22.04 works again.** 7.4.1 stopped at the system packages there.
- **A Live API server with an option that has no value takes changes again,** where Jen can read the server's file over SSH. (Corrected in 7.4.3: this release believed a file that Kea had written itself, and so the first change after the update erased an option value that 7.4.0 had saved over Live API. 7.4.3 does not. See its entry.)
- **A change that is waiting to be settled can be ended on the server's Write mode card,** and Settings, System, Updates says when one is waiting. (Corrected in 7.4.3: it said "can always be ended". It cannot in the change's first two minutes, or while Kea refuses it or does not answer. It also said "Look there before you update": the Updates line arrives with this release, so on 7.4.0 or 7.4.1 look at the notice on the Servers page and at the server's Write mode card.)
- **An import into two servers that would end the same is taken.** 7.4.1 refused it in three cases.
- **A few saves that 7.4.1 took are now refused,** because they would have lost option bytes or left two servers different. See "Live API" and "Imports" below.
- **No helper update.** The Kea host helper is still build 27.

### Installing and upgrading

- **A fresh install on Ubuntu 22.04 stopped at the system packages.** The installer asked for `mariadb-client-core`, which 22.04 does not have. It now asks for `default-mysql-client-core`, which 22.04, 24.04 and 26.04 all have, and only when the box has no `mysql` and no `mariadb` command. That package is MySQL's client, and apt would remove a MariaDB server to install it, so the installer also tells apt to remove nothing. CI now asks apt on all three releases for every package the installer names.
- **After a Jen server is moved from Ubuntu 24.04 to 26.04, Jen does not start until `sudo ./install.sh --upgrade` of the installed release has been run.** The upgrade page, the administrator guide and the troubleshooting guide now say so. This was done on a real release upgrade of a 7.4.1 box before it was written.
- **Settings, System, Updates says when a configuration change is waiting to be settled,** and links to the server's Write mode card. It reads Jen's own records of the change, so it also shows after the notice on the Servers page was dismissed.

### Live API and values Kea does not report

Kea answers over its API with an empty value for an option that holds sub-options (such as 43, 82 or 122) when its value is written as bytes. 7.4.1 began to refuse a change that would erase such bytes. This release mends what that refusal got wrong.

- **An option with no value no longer stops a Live API server that has SSH.** Kea gives the same empty answer for an option 43 that has no value and for one whose bytes it does not report, and 7.4.1 refused every change for both. Jen now looks in Kea's own file: with no bytes there, the change goes through. (Corrected in 7.4.3: Kea writes that file itself after every change over its API, with no value for bytes it still serves, so the file was no proof. 7.4.3 asks it only when Kea has started from it.) Without SSH it cannot tell and still refuses, with a sentence that says so. An option marked `never-send` with no value is not refused.
- **Bytes that 7.4.1 could still erase are now refused.** Two shapes passed its check: option 43 with your own definition of type `empty`, and bytes in a subnet while the sub-options are at the global level.
- **A server is no longer locked by the refusal.** With SSH, bytes that Kea does not report no longer read as a file edit, so saving, deleting and the switch to File over SSH work again. An unfinished change that could not be settled now has a box on the Write mode card that names what is given up. When a change to several servers fails on one, the servers already changed are put back, and the line says which option was put back without its bytes; before, one server kept the new configuration.
- **The switch to File over SSH takes the file as it stands** where writing it would lose such bytes, also with "discard it" ticked. The page says so, and names the restart of Kea it needs.
- **Saving option 43 adds its definition beside a client class that defines 43 for its own clients.** 7.4.1 refused that save.
- **The guide's fix for an option 43 with no value kept Kea from starting.** Adding the `binary` definition alone does that. The guide now gives the two steps together, each run on Kea 3.0.5, 3.2.1 and 3.3.4.
- **The sentence for a reservation says what works:** delete the reservation and add it again without the option. Editing it keeps the option.
- **A file that a switch on 7.4.0 or 7.4.1 wrote is not taken as evidence** until Kea has loaded it or a later change was sent over the API. Until then the refusal names a restart of Kea. (Corrected in 7.4.3: a later change over the API is what can have put such a value into the running Kea, and the file Kea wrote after it does not show it. 7.4.3 takes no file Kea wrote as evidence until Kea has started from it.)

### Imports

- **An import into two servers that would end the same is no longer refused.** 7.4.1 refused it when Kea had written one server's configuration file itself (Kea writes out values such as `next-server 0.0.0.0` that a hand-written file leaves out), when two servers on Live API differed only in what Kea writes out, and when one file still used Kea's older key names beside a server that answers with the new ones. Jen now asks each server's daemon its version, whatever its write mode, and treats what Kea writes out by itself as the same as long as that value is in force on the second server too. The older names count as the new ones on Kea 3.0 and 3.2.
- **A subnet's `interface` is left out of the comparison,** as a shared network's already was.
- **Where the servers do differ, the refusal names the first setting that differs** with each server's value.
- **One case that 7.4.1 let through is now refused:** an empty value that turns off a DDNS suffix, a generated prefix or a host name character setting on a shared network or subnet of one server, where the second server inherits one. Those servers ended different.

### Corrected from the 7.4.1 notes

- The 7.4.1 notes said a change that 7.4.0 left waiting "is finished without the check for values Kea does not report". 7.4.1 did the opposite: it applied the check, and where the configuration held such a value the change could not be settled at all. The sentence is corrected in place below. In 7.4.2 such a change is ended with the box on the Write mode card.

### Tests and CI

- New job `installer-packages`: on bare Ubuntu 22.04, 24.04 and 26.04 images, apt is asked for every package the installer names.
- The whole unit suite was also run once against MySQL 8.0 for this release, and a fresh install was run on arm64 under emulation. Neither found a product fault.

### Known limits

- On a Live API server with no SSH, bytes and a sub-option of the same option in the same place are not seen, and a change can lose the bytes. Kea's answer there is the same as for a correct configuration. Give the server an SSH host, or use File over SSH for it.
- On a Live API server with no SSH, an option 43 with no value in a subnet whose sub-options are at the global level is refused, although nothing would be lost. Jen cannot tell it from bytes there.
- On a Live API server with no SSH and two or more such places, mend the file by hand as the troubleshooting guide says.
- A rollback writes the server's file too, so bytes Kea does not report are gone from the file of a server that was put back. The line says which option.
- While a change waits, a file edited by hand to add such bytes, followed by a restart of Kea, puts the bytes into the running Kea where Jen cannot see them. Settling with the box ticked then takes them out of the running Kea, as the box says it may. The change can stay waiting because of the file edit, and that message does not name the bytes; the switch to File over SSH with the box ticked ends its message with "nothing was changed" although the running Kea lost them. A restart of Kea brings back what the file has.
- An import still matches subnets by their ID. A subnet that a server holds under a different ID than the file's is not compared, and neither is a global setting the file does not bring.
- In a pair of one Live API server and one File server, a value only the Live API server holds is judged by that server's own defaults alone, as in 7.4.1.
- On a box with `mysql-server` whose root account the installer cannot use, answering yes to a local database makes apt remove `mysql-server` to install `mariadb-server`. This is older than 7.4.2 and is not changed.

## [7.4.1] - 2026-12-28

*A PATCH to 7.4.0 on the **stable** channel (both channels are offered it). It adds support for Ubuntu 26.04, fixes a fault that could write only part of a save, and takes the open rows of the executing pass on 7.4.0-beta.5, the code 7.4.0 promoted. It adds no migration, no configuration setting, no helper build and no sudoers line. Three bundled plugins are released with it. Nothing needs a step.*

### What an operator does or notices on the upgrade

- **Ubuntu 26.04, Python 3.14 and MariaDB 11.8 are supported,** beside 22.04 and 24.04. Jen's own certificates for mail, webhooks, DDNS providers or single sign-on may need a new CA certificate on 26.04. See "Ubuntu 26.04" below.
- **A save that used to be written in part now fails whole and reports an error.** See "The database" below.
- **An import into two or more servers is now refused when the servers would not end the same.** Before, it could succeed and leave them different.
- **A limited account no longer learns who holds a global reservation** from Explain, the Investigation page, search or the Timeline.
- **Deleting an IPv4 subnet now removes more than the subnet.** Its note and its client problems are deleted. See "Subnets and limited accounts".
- **Health has a new row, "Servers are one HA group".** With one Kea server it is skipped.
- **No helper update.** The Kea host helper is still build 27.

### Ubuntu 26.04, Python 3.14 and MariaDB 11.8

- **The installer accepts Ubuntu 26.04.** CI runs the unit suite on Python 3.14 with MariaDB 11.8, and runs the installer and the upgrade from 7.4.0 on 26.04.
- **MariaDB 11.6.2 and later.** These releases switch `innodb_snapshot_isolation` on by default. With it, two writers of one row could collide with "Record has changed since last read". Jen's database sessions now switch it off, so they behave as on every earlier MariaDB. MySQL and older MariaDB ignore the statement.
- **A Kea certificate chain is judged the same on every Python.** Python 3.13 and later add two checks to the default certificate test. Jen does not apply them to Kea's API, so a private CA that worked keeps working.
- **A private CA used for anything else needs `keyUsage` on 26.04.** Email (STARTTLS), webhooks, DDNS providers and single sign-on keep Python's own checks. A CA made with a plain `openssl req -x509` has no `keyUsage` and is refused there. The troubleshooting guide says how to make the CA certificate again from the same key and name. Docker installs are not affected.
- **A Kea host on 26.04 runs sudo-rs,** which words its refusals in its own way. A host without the helper was read as an error there. It is now read as a host without the helper, so the legacy path answers.

### The database

- **A lost connection or a deadlock could leave only the last part of a save written, with no error.** The connection pool ran the failed statement again on a new connection, so the statements before it were lost and the last one was kept. This was in every release that used the pool, 7.3.2 and 7.4.0 included, on every supported database. The statement is now never run again: the save fails whole, with an error. A save of one statement that was retried without a word before now gives the error too. A connection that died while idle is still replaced before use.
- **The REST API judged a lease by the box's local clock.** On a Jen box whose clock is not set to UTC, `active` for a lease and `online` for a device could be wrong by the difference. West of UTC, an expired lease showed as current. Both are judged in UTC now.

### Imports

- **An import leaves every server with the same import, or writes nothing.** With two or more servers that take changes, Preview compared only the reservations and the new subnets. Two servers whose files already differed in a client class or a global option got "Import Complete" and ended different, and only the first server's lines were shown. Preview now compares the client classes, global options, option definitions, shared networks, subnets and reservations that the file brings or the import changes. It names each server and what differs, and writes nothing until they agree. The preview shows every server's lines and changes. A difference in something the file does not bring and the import does not change is not compared.
- **A file that reserved one address or one MAC twice could write the subnets and then no reservation at all.** A `dhcpd.conf` or a Windows export now leaves the second one out and names it. With one server too, reservations kept in Kea's configuration file are checked before anything is written.
- **A client class of the same name is kept as it is in Kea,** where the import replaced it. A pool whose class cannot be written is now imported unguarded and named. Behind `deny members of` or two `allow members of` lines, that case had made a configuration kea-dhcp4 refused.
- **An import does not write over a subnet Jen lists.** An IPv4 subnet ID that Jen's own list gives to another prefix, and that Kea does not have, is now refused at Preview.
- **A server option your file writes by name is no longer added a second time** by the import.
- **A host's `next-server` and `filename`,** its own or its group's, now reach its reservation. They were dropped. Lifetimes and timers that a reservation or a class cannot hold are now named.
- **Options 43 and 150 can be written.** Jen wrote both in a form kea-dhcp4 refuses. They are now written as bytes, by the Options page and by the import. For option 43, Jen also adds an option definition of type `binary` when the configuration has none. Without one, kea-dhcp4 sends the bytes only where they read as sub-options, and otherwise sends an empty option. A configuration that uses 43 for sub-options gets no definition.
- **Confirm writes what you previewed.** One upload previewed in two tabs let the first tab's button write what the second showed. That is refused now, as is a second Apply or retry of one import while one runs.
- **A waiting import can be finished.** Adding the reservations of an import whose restart failed was refused for good once you had mended the file, or once a write mode or the server list had changed. It now asks only whether the imported subnets are there. The waiting page lists what waits and can discard it. The thirty minutes start again at every step. A subnet name you changed while it waited stays. An account holds at most five imports at a time.
- **With one server, a lost answer during an import is read back,** as with every other change.
- **Smaller:** a refused Add subnet keeps what you typed. The IPv6 review table fits the screen and puts you in the field it refused. Edit subnet no longer says a blank Interface is left unchanged. The Interface hints say the name is written to every server. The waiting page keeps saying that Kea did not restart, and Health names a pending incident in words. A disabled button looks disabled.

### Subnets and limited accounts

- **A global reservation is shown to accounts with every subnet only, on the IPv4 pages too.** Explain, the Investigation page, global search and the Timeline showed a limited viewer, admin or API key the name and address a global reservation holds, for the exact MAC or host name. The plugins and the IPv6 pages already withheld it. Explain now says that a global reservation it does not read may change the result. This was so in 7.3.2 as well.
- **A deleted IPv4 subnet's ID no longer carries anything to the next subnet that gets it.** An IPv6 subnet stayed paired with the ID, so an account given the new subnet saw the old IPv6 one. An alert channel limited to the old subnet got the new one's alerts. Devices and events of the old subnet were listed under the new one. The delete now unpairs the IPv6 subnet, takes the ID out of every channel's scope, leaves devices and events with no subnet, and deletes the subnet's DHCPv4 client problems and its note. All of this happens only after Kea has taken the delete. The confirmation says so when the subnet has a note. A device or event with no subnet is shown to accounts with every subnet only.
- **The single sign-on subnet map is yours and is not rewritten.** The delete names the groups that still list the ID. Their members get it again at their next sign-on until you change the map. The setup wizard's removal of a subnet does the same as the delete.
- **A limited account can no longer test whether an interface-id is in use** in an IPv6 subnet it cannot see.
- **The page of reservation text options** calls an identifier by its type, links only a MAC address, no longer lists a vendor option as the boot file name, and can be read on a phone.

### Changes to Kea over its API, and settlement

- **One lost reply no longer splits a pair because Kea lists things in its own order.** Before Jen calls a change done, it compares what it sent with what the daemon says it runs. Kea does not keep the order of shared networks, address pools, delegated-prefix pools and option lists, and Jen compared them by position. After one lost reply, a change that added a pool below an existing one, or a network whose name sorts first, was called "not this change" and could not be settled. Jen now matches those lists by what each entry names.
- **The same was true of defaults Kea writes out.** A reservation with an option of its own, and client classes, networks and subnets with no pool, get defaults that Jen did not have on record. They are recorded from real kea-dhcp4 and kea-dhcp6 3.0.5, 3.2.1 and 3.3.4.
- **A value Kea does not report over its API is no longer replaced with nothing.** An option that holds sub-options, such as 43, 82 or 122, and is written as bytes with no definition, reads back empty from Kea. A Live API change, a write of the file from the daemon, or a switch of a server to Live API could then empty it, as in 7.4.0. Jen now refuses, and says which option and where. For option 43, saving it again on the Options page adds the definition that lets Kea report it. The Options and Subnets pages say when a value is not reported. A file that an earlier release already wrote over the API has lost those bytes, so enter them again. A custom option written as bytes also no longer reads as a change that was not made, where Kea answers it in capitals and without its name.
- **A change that was not proved is now said to be that, and settling it ends the notice.** A change Kea accepted and then did not confirm was reported as a failed rollback, with steps to undo it. The notice stayed after **Settle it now** had finished the change. It now reads NOT PROVED, and settling it, or the next change of that daemon that ends well, ends the notice and Health's row. Finishing it says which server a change set had put back.
- **A restore from Config history reads the file back when the answer to its write is lost,** as a change set does. Jen also waits and asks once more before it says a file is unchanged.
- **Smaller:** a server nothing was sent to is not listed as needing hands. A line no longer says both that a file is unknown and that it holds the change. A blocked Live API card says so at the step that blocks it. The not-proved banner links the Write mode card it means.

### HA, Health and the Problems clock

- **With IPv6 on, kea-dhcp6 has its own choice of server.** The IPv6 pages and routes followed kea-dhcp4's choice. Restarting only kea-dhcp6 on one server gave a 503 or a short list on the IPv6 lease pages. The IPv6 lease and reservation reads, the DDNS pages, Health and Doctor now follow the server whose kea-dhcp6 says it is serving, as the alert loop last read it.
- **"More than one HA group" is said of two groups only.** It was drawn over one pair with a backup only one side lists, with mixed URL spellings or with the HA hook listed twice. It is now asked of kea-dhcp6 too, and Health has a row for it.
- **A takeover between two requests no longer sends a false recovery.** The Servers page says when no kea-dhcp6 of a pair answers. It no longer says Jen writes only the first server, and it no longer counts down to partner-down where `max-unacked-clients` is 0.
- **A Kea host whose clock steps back no longer stops counting DHCP refusals** until the log passes the old mark, once Jen has measured the new offset from a lease. This happens in autumn, or when the host's time zone is set. It was so in 7.3.2 too.
- **A line dated far ahead before the first measurement does not become Jen's place in the log.** A forged line could hide the honest lines after it.

### Investigation logging

- **Jen no longer arms the Kea host again over a file that no longer carries its marker.** That happened when a second Jen on the same Kea had extended and turned off the session, or somebody had put the file back by hand. The page then said logging was on while the daemon was at its own level. The session now ends, and the audit log says it was ended outside this Jen.
- **A daemon you stop just after Jen restarted it is shown as left stopped,** not as a failed restart. Where Jen cannot prove a restore, the message says when **Forget** will take the session.
- **Where a process of the daemon runs while its unit is stopped, Jen no longer tells you to stop it.** It says how to find out whose it is.
- **When Jen cannot record a session after arming the host, it disarms the host,** so Turn on is not refused until the deadline.
- **The banner and the Servers page say what Jen knows of a session that is not finished.** Jen waits 75 seconds for a slow restart, longer than the helper's own 60.

### Plugins

- **IPAM Lite 1.10.2.** A laptop or phone whose DUID was made from its other network interface was reported in conflict with itself as soon as it took its reserved address, and alerted. It no longer is. The cost: on a reserved address whose lease carries only that DUID's MAC, an entry with another device's MAC is not noticed now either. Write the DUID in the entry. A refusal asks only for what an entry can carry. The IPv6 CSV preview counts the lines of your file and names a second spelling of one address that it drops. "Static" and "Planned" can be read in the light theme.
- **Presence 1.4.2.** Switching IPv6 off while a device's expiry was held left the device "home" for good. It is now judged once on IPv4.
- **Network Discovery 1.5.2.** The link to the IPv6 view can be read in the light theme.
- **The plugin loader.** On an empty database with plugins already enabled, Jen's own tables are now created before the plugins record their migrations. An installed plugin copy that this version cannot run no longer hides the bundled copy it can. A broken installed copy of a bundled plugin can be removed from the Plugins page.

### Tests and CI

CI has a fourth unit leg, Python 3.14 with MariaDB 11.8, and runs the install and upgrade jobs on Ubuntu 26.04 too. The upgrade jobs start from 7.4.0. The tests' own database connections now run in UTC, as Jen's do.

### Not proved

A real Kea from ISC's Ubuntu 26.04 packages was not installed. The in-app updater was not run end to end on 26.04. arm64 was not run. The settlement and lost-answer changes were tested against stand-ins and recorded replies, and only the ordering and defaults changes against real daemons. The HA changes were tested against scripted Kea replies. The system scenario with two real hot-standby pairs passed on this code; it stops kea-dhcp6 on the primary and reads the Servers page, Health and the REST list, and it does not ask the IPv6 lease pages which server they read.

### Known limits

- A session of investigation logging stays open over a stopped unit while a second daemon of the same program runs on the Kea host. Start the unit, or use **Forget** an hour after the deadline.
- A hidden subnet's relay address that lies inside a visible prefix still tells a limited account that much.
- The Reserved mark on Leases, Devices and the dashboard still counts a global reservation for a limited account. It names no holder.
- A new subnet with a deleted one's ID still shows the old lease history chart, and the plugins' stored rows for that ID, a Network Discovery schedule for one.
- The IPv6 subnet configuration the Subnets page shows is still read from the first configured server.
- Two HA pairs with the same peer names, different URLs and the same subnets are not reported as two groups.
- A clock step on a host whose offset Jen has never measured is not detected, and neither is a step that falls during the upgrade itself.
- "Unchanged" after a lost File over SSH write does not see a write that starts on the host later than the second read.
- A change finished by switching a server's transport, or by a File write of the same daemon, does not say which server a change set had put back.
- Removing option 43 leaves the definition Jen added.
- A Windows export's option 43 with several values is still skipped with a warning.
- A vendor option with code 6 or 67 in a hosts database is still read as the DNS or boot file option outside the reservation text page.
- IPAM Lite still reads a reservation by flex-id as another client's.
- Presence: a device seen only as an IPv6 neighbor, with no lease, on a subnet the Jen host is not on, stays online after IPv6 is switched off.
- Network Discovery's yellow warning text and IPAM Lite's address map cells are still hard to read in the light theme.
- A change that 7.4.0 left waiting to be settled is held to the check for values Kea does not report, and where the configuration holds such a value 7.4.1 cannot settle it. Settle such a change before the upgrade to 7.4.1, or upgrade to 7.4.2, which can end it. (Corrected in 7.4.2: this line said the change was finished without the check.)
- A file that holds two option 43 entries as bytes with no definition cannot be mended one entry at a time over the API. Use File over SSH for it.
- An import's Preview can pass and its Apply then be refused for a value Kea does not report. Nothing is written.
- The comparison of the servers of an import reads a few things by how they are spelled: a server id in capitals, an option written by name on one server and by code on the next, the order of `interfaces`, of `relay-supplied-options` and of reservations, and several IPv6 pools written uncompressed on one side. Such servers are refused as different and nothing is written. Address pools are compared as ranges.
- The DHCPv6 Options page can still write one of options 45, 56, 66, 94, 95 or 96 as bytes on a File over SSH server. A later Live API change of that server, or its switch to Live API, is then refused.
- The HA maintenance check before a restart does not ask whether the servers are one HA group. The Servers page and Health do.
- The setup wizard's removal of a subnet deletes the subnet's note without asking first.
- On a Kea host on Ubuntu 26.04 without the helper, sudo-rs does not read two lines of the documented legacy sudoers grant, so restarting kea-dhcp6 and reading the log through that grant do not work. Install the helper.

## [7.4.0] - 2026-12-28

*Stable. Everything below shipped beta-first between 2026-12-17 and 2026-12-26.*

**Beta history:** 7.4.0-beta.1, 7.4.0-beta.2, 7.4.0-beta.3, 7.4.0-beta.4, 7.4.0-beta.5.

7.4.0 is the IPv6 release. With Jen's IPv6 switch on, IPv6 leases and reservations are read and written wherever kea-dhcp6 keeps them, kea-dhcp6 is monitored the way kea-dhcp4 is, the REST API and the plugin API reach IPv6, and kea-dhcp6's subnets, shared networks, delegated-prefix pools, options, client classes and DDNS naming are managed from Jen, over SSH or over Kea's API, with its HA state shown and alerted on. Investigation logging, Explain, Trace and the Problems inbox reach a DHCPv6 client, a `dhcpd6.conf` and a Windows DHCPv6 export can be imported, and the seven bundled plugins have new releases. IPv6 is still off by default. An install that leaves it off sees no IPv6 row, field, button or Health row, but it does get the changes to Kea, HA, the importers, the Problems inbox and who may see what that are listed under "What an IPv4-only install sees". An operator on 7.3.2 upgrades the normal way, `sudo ./install.sh` on the new tarball or the in-app updater, and then presses **Update helper** on each Kea host.

### What an operator does or notices on the upgrade

- **Migrations 44 to 47 run by themselves.** 44 widens one column of Jen's own database by two characters. 45 adds four nullable columns to `lease6_history` and the table `device_duids`. 46 adds `users.subnet6_access` and `api_keys.subnet6_access`, so that an account or API key can be given an IPv6 subnet by its own id. 47 widens `client_problems.ip` to 45 characters, adds `duid` and `duid_key` and rebuilds the unique key to carry the DUID. No row is touched.
- **Press Update helper on each Kea host** (Settings, Kea, SSH). The release carries Jen Kea host helper **build 27**, with no new op and no sudoers line. A host left on an older helper keeps that helper's behavior and Jen still works with it, but kea-dhcp6's investigation logging needs a current helper, and proving a kea-dhcp6 file over Live API needs at least build 23.
- **A host with no helper** (the legacy sudoers grant) is affected once: after investigation logging Jen now sends `systemctl try-restart`, which the documented sudoers line grants for kea-dhcp6 and not for kea-dhcp4, so there Jen restarts no kea-dhcp4 and says so.
- **Check `[kea6_db]` if kea-dhcp6 runs beside a kea-dhcp4 that keeps its data somewhere else.** `[kea6_db] leases` and `reservations`, when not written, take `[kea_db]`'s values only where `[kea6_db]` has no `host` line of its own. A `[kea6_db]` that names its own host holds kea-dhcp6's leases and reservations unless it says no. If kea-dhcp6 is on a lease file beside a kea-dhcp4 on MySQL, write `leases = no` (and `reservations = no` if it has no hosts database Jen can read) under `[kea6_db]`: until you do, the IPv6 lists are read from that database's empty tables and show nothing, with no sentence. With `[kea_db] reservations = no` and no `host` line in `[kea6_db]`, Jen asks kea-dhcp6 itself for IPv6 reservations, and those in a hosts database then need the `host_cmds` hook library.
- **New optional settings.** `[kea6_db] reservations` says whether that database holds reservations, `config_transport6 = api` puts a server's kea-dhcp6 on Live API, and `[kea6] dhcp6_log_path` names kea-dhcp6's log (default `/var/log/kea/kea-dhcp6.log`). None is required. A server whose kea-dhcp4 is on Live API keeps kea-dhcp6 on File over SSH until a superadmin switches it too.
- **Some counts now say "Not read."** An install that reads IPv6 from Kea's database, in direct mode, with no kea-dhcp6 address shows "Not read." for its IPv6 reservation counts, because Jen cannot ask kea-dhcp6 for the reservations of its configuration file. Give the server a kea-dhcp6 address under Settings, Kea.
- **With two Kea servers that are not an HA pair, Jen reads the first one,** also when one slow heartbeat went unanswered. With a standalone first server and an HA pair beside it, 7.3.x read the pair's primary; 7.4.0 reads the first server.
- **DDNS naming and D2 configuration need access to all subnets.** An admin limited to some subnets could save the global DDNS naming of kea-dhcp4 and add or remove a D2 zone or TSIG key; the five requests are now refused for such an account, and the tabs show the values with no control that changes anything. 7.3.2 and earlier keep this gap.
- **A text option you imported before may reach clients cut or doubled.** See "Text options and option lengths" below.
- **If a script reads Jen's output:** the REST API's 502 for a Kea that was not reached carries `transport`, two messages that are Jen's own no longer begin "Kea refused ...", `jen_subnet_reserved_hosts` prints no sample where the count was not complete, and `jen_kea6_up` is left out where there is no kea-dhcp6 to ask. A count Jen read prints a zero for a subnet with none; a missing series means "not read".

### IPv6 leases and reservations

- **Leases come from kea-dhcp6 itself where no database holds them.** An install whose kea-dhcp6 keeps its leases in a lease file or in PostgreSQL had no IPv6 leases in Jen at all. Jen asks `lease6-get-page`, in pages of 1,000 kept for ten seconds, which needs the `lease_cmds` hook library, and the page says so when it is missing. Which source is read is decided by `jen.config` alone, never by what Kea answers.
- **The IPv6 Leases list is a full list.** It sorts on every column, pages, filters by type, by "expiring within the hour" and by reserved clients, releases a lease or a delegated prefix on every configured Kea server, marks a reserved client and carries the Investigate action. New audit actions are `RELEASE_LEASE6` and `BULK_RELEASE_LEASE6`.
- **Reservations are read and written wherever kea-dhcp6 keeps them:** its configuration file (global, per subnet and under a shared network), a hosts database Jen has an account on, or one Jen asks kea-dhcp6 for through the `host_cmds` hook. Until now they were two SQL statements with an Add and a Delete and nothing else. The list sorts, searches, pages and filters, and has Edit, notes, bulk delete and a CSV export and import.
- **Jen checks a reservation before it saves one.** Kea accepts into its database an address, a prefix or a client that its configuration file already reserves, so Jen reads every reservation first and refuses a second reservation for one client in a subnet, or an address or prefix another client holds there, except where kea-dhcp6 says `ip-reservations-unique: false`. While the file's reservations cannot be read, Add, Edit, Delete, bulk delete, export and import refuse with the sentence.
- **An edit keeps what Jen does not show** (client classes, options and user context). If Kea refuses an update it has by then removed the old reservation; Jen puts it back, or says it could not and prints what it held.
- **A read that could not be made says "Not read." and why, and prints no count.** A count of reservations is of all of them or is not made. One part is still missing: see "Known at release".
- **Devices and DUIDs.** A DUID is linked to a device when kea-dhcp6 captured its hardware address, or by an administrator; a MAC found inside a DUID is offered, never assumed.
- **Everything IPv6 reads goes through the store's door** with the caller's subnet scope as a required argument, so a lease or reservation of a subnet an account may not see is never read into the page, counted or exported. Both engines give the same rows, counts, order and pages for the same data on MariaDB and MySQL 8. Safety invariants KEASTORE-029, KEASTORE-030, KEASTORE-031 and KEASTORE-034.

### Monitoring, alerts and the REST API

- **kea-dhcp6 is monitored.** Health has a row "kea-dhcp6 reachable", a kea-dhcp6 that stops shows under Needs attention and sends the existing Kea down and Kea up alerts, and a server that runs no kea-dhcp6 is left out, not reported down. A kea-dhcp6 address that reaches kea-dhcp4 reads as down on Kea 3.2 and 3.3; Kea 3.0 ignores the name of the daemon asked, so there such an address still reads as up.
- **Pools of up to 1,048,576 addresses or delegated prefixes have use figures:** use bars, Reports peaks, Scale to Pool, the utilization and exhaustion alerts and `/metrics` series. A larger pool has none, by design.
- **A new IPv6 lease alerts by DUID** under the existing new-lease alert. An IPv6 alert reaches a subnet-limited channel through the paired IPv4 subnet, and one about an unpaired subnet goes to channels with no subnet limit.
- **A hung kea-dhcp6 costs a wait.** Health waits up to twenty seconds for each server whose kea-dhcp6 neither answers nor refuses, and some pages that ask kea-dhcp6 wait up to ten.
- **The REST API reaches IPv6:** `GET /api/v1/subnets6`, `GET /api/v1/leases6`, `GET /api/v1/leases6/<duid>`, `GET /api/v1/reservations6`, `POST /api/v1/reservations6` and `DELETE /api/v1/reservations6/<key>`, all in the OpenAPI document. A figure Jen could not read is `null` with its sentence in `not_read`, never 0, a read that could not be made is a 503, and with IPv6 off each answers 404. `GET /api/v1/servers` and `GET /api/v1/health/kea` carry a `kea6` object for each server while IPv6 is on. A reservation write may change Kea's configuration file and restart the daemon, and the documents now say so.

### Managing kea-dhcp6's configuration

- **Subnets, shared networks and delegated-prefix pools.** An administrator with every subnet adds an IPv6 subnet and adds or deletes an IPv6 shared network; an administrator who sees a subnet moves and deletes it. A subnet with a current lease or a reservation, or whose counts could not be read, is not deleted. What Jen does not edit in a pool is kept. The Edit page writes only what you changed, so a lifetime the subnet inherits is a placeholder and a save with nothing changed sends nothing. A pool list you change is written to every Kea server as the page shows it: Jen assumes its servers are copies of each other. IPv6 subnets also have an **Interface** field, because kea-dhcp6 picks a subnet the Kea host is attached to by its `interface`, and without one such a subnet served nobody.
- **Who sees an IPv6 subnet.** An account or API key can be given one by its own id; what it saw through a paired IPv4 subnet it still sees. A deleted subnet's id is now taken out of every account's and API key's lists in the same transaction as Jen's own record. It acts at delete time only, and other stores still keep the id: see "Known at release". Alert channels with a subnet scope, Local DNS Sync, Host Watchdog, Switch Port Locator and the linked device of a DUID on Investigate are judged through the paired IPv4 subnet alone.
- **Options, client classes and DDNS naming** have their IPv6 halves. Options are set at five levels (global, shared network, subnet, address pool, client class), seventeen by name and any other code as hex. Classes take rules from a builder or your own expression, attach as a guard or an additional class, and reorder; Jen writes the key names Kea 3.3.4 accepts. Naming writes the `dhcp-ddns` block of `Dhcp6`, and reverse-zone hints include `ip6.arpa` zones. Reconcile compares IPv4 records only and says so.
- **Deleting a class checks every place a class name can be written,** in both families, and names each one, since Kea would accept the deletion and send what is left to clients. A reservation in a hosts database that names a class is not seen by the check.
- **Move needs the Move button.** A page script disabled a control that submits on change before the form was sent, so in 7.3.2 and earlier the Move select moved a subnet to the top level whatever network was chosen, the Reservations CSV import and its dry run sent no file, and the IP map's picker and the Problems filters did nothing. A subnet that left its shared network this way has to be moved back. A write to Kea no longer happens on change, and the move routes refuse a form without their field. Safety invariant FORM-001.
- **RBAC-009:** a change to Kea that no single subnet owns needs a caller with every subnet.

### kea-dhcp6 over Live API, and changes Kea did not answer

- **kea-dhcp6 has its own write mode, readiness check, consents and half-done change,** sent to its own address with no restart. D2, `control-sockets`, kea-dhcp6's `server-id` and investigation logging stay on the file path. A server set to Read-only is Read-only for both daemons, also where Read-only is derived from having no write path.
- **Only Kea's own answer to a `config-set` proves it (both daemons).** Kea shows the same digest and document in opposite cases, so a refused change could be written to the file and a daemon serving nobody could be reported as unchanged. A `config-set` with no answer is now sent once more, the same document, after 15 seconds, only when nobody changed the daemon in between. When the daemon cannot be shown to run the change and nothing else, nothing is written to the file and the record stays on the Write mode card with a line that says what Jen read. A server in a change set that was sent the change and did not answer reads NOT PROVED. A refusal is followed by the previous configuration, because a refusal at the lease database or the commit leaves a daemon alive with no lease manager.
- **Settle it now asks Kea.** It sends the daemon the configuration the daemon itself shows and lets the answer decide, and "finished" means the daemon's document and the change are equal in both directions. It and a switch of the write mode need a fresh readiness result. A restore from Config history over an unsettled change asks the same question.
- **One lost reply usually no longer splits a pair:** each read the change depends on is asked up to three times. It still can where Kea lists shared networks or pools in another order than Jen sent them, and that pair then cannot be settled; restore the revision before and make the change again.
- **A subnet's valid lifetime can now be edited in Live API mode.** Kea writes a minimum and maximum equal to the lifetime into every subnet, and a change of the lifetime alone was refused. A range you wrote yourself is left for Kea to judge. Three ways Kea re-spells a hand-written file (a pool range that is exactly a prefix, a `comment` key, the capitals of a `server-id`) no longer block Live API changes.
- **Over SSH, a lost answer to `apply-config` is followed by reading the file back, in a change across servers only.** A write that landed is put back with the others, a file that cannot be read is named in a notice, and "was never changed" is said only when the read says so. A restore from Config history and an import to one server do not ask: there a lost answer can still leave the file changed without a word.
- **The Servers page restarts the daemon that did not restart,** names it in the banner, and ends the banner when the daemon is found running again. Safety invariants CFG-002 and CFG-006 were rewritten and CFG-009 to CFG-014 are new.

### High availability

- **kea-dhcp6's HA state is shown and alerted on, not operated.** With IPv6 on, the Servers page, Health ("kea-dhcp6 HA state healthy"), `GET /api/v1/servers` and the existing HA failover alert cover it. The HA actions, Planned maintenance and Compare Leases remain IPv4.
- **A server whose partner is gone no longer reads healthy (both daemons).** Kea's own state stays `hot-standby` or `load-balancing` when the partner dies, so Jen reads `status-get` and the server's scopes and says whether it answers nobody yet, its own share only, or alone. `GET /api/v1/servers` adds `ha_partner_unreachable`. "No server answers clients" is said only when no member may be answering.
- **The alert tells the state in between after fifteen seconds,** `partner-down` at once, and never announces a recovery from silence. The fifteen seconds are sized for Kea's default `heartbeat-delay`; at default timers an eight-second restart of a load-balancing server can send four alerts.
- A primary that comes back is read while it is still `waiting`, with the leases of before the outage, and for kea-dhcp4 a server that is serving is read before one that is not. A clock set back no longer pins a dead server, a passive-backup pair with one backup down still has a working one, and a pass of the alert loop longer than ninety seconds still tells the state in between.
- **More than one HA pair on one Jen is not supported, and the page says so.** It is not built. The Servers page shows a sentence when Jen's servers are more than one HA relationship, or a pair beside a server with other subnets, and the README and the admin guide say the same. Safety invariants HA-001 to HA-003.

### Investigation logging, and a daemon you stopped

- **Investigation logging reaches kea-dhcp6.** The Servers card and the Trace page have a second row for it, with its own record on the Kea host, its own deadline and its own restore; turning one daemon off changes nothing of the other. It needs a kea-dhcp6 the host can verify a restore on, a log file under `/var/log/kea` or a control socket with a full path. ISC's packaged configuration has neither, and there the turn-on is refused and says which to set. The one opt-in switch covers both daemons. Jen keeps kea-dhcp6's sessions in a setting of their own, so a box that goes back to an earlier release reads its own record.
- **A daemon you stopped stays stopped.** Earlier releases restarted the unit after a restore, which started a DHCP server its operator had stopped. The Kea host and Jen now send `try-restart` only, and Jen only when the host says the unit runs. A daemon started by hand beside a stopped unit is reported as running outside its unit, not closed as done.
- **A session that could not be turned off now can.** On a file with no `loggers` entry, putting the logger back left `"loggers": []`, which Kea refuses, so kea-dhcp4 stayed at DEBUG 55 past its deadline; this is in 7.3.2 and earlier. The restore removes the key. A host stuck this way today is put right by hand: delete the `loggers` entry Jen created (the one carrying `jen-investigation`), leaving no `loggers` key, reload or restart kea-dhcp4, then Forget on the Servers page if Jen still shows the session.
- **A daemon with no logger entry of its own logged nothing for the length of a session,** its INFO lines included, because the entry Jen added had no output. It has one now.
- **The helper** works each daemon's record under its own guard, so one daemon's trouble no longer keeps the next at DEBUG, bounds every call it makes, and puts a logger back within two minutes of the deadline. Safety invariants INV-018 to INV-029.

### Explain, Trace and Problems for a DHCPv6 client

- **Explain** takes a DUID or the IPv6 address of a lease and says what kea-dhcp6 would give that client and why: the subnet Kea selects, the reservation, the classes, the pools, the options and lifetimes, with the address and the delegated prefix answered separately. The answer is definite only where the rule was checked against real kea-dhcp6 3.0.5, 3.2.1 and 3.3.4. Elsewhere it says Jen cannot tell and names no winner, leases or reservations that could not be read are said to be unread, and a class test outside the grammar Jen reads is shown verbatim. For a client with two IA_NAs the page names one.
- **Trace** takes a DUID or an IPv6 address and reads kea-dhcp6's own log. There is no NAK in DHCPv6: a refusal is a status code inside an ADVERTISE or REPLY, shown at DEBUG 55 and, at INFO, only for a failed allocation. A client that no subnet matched shows nothing at INFO, and the packet says so. The packaged kea-dhcp6 logs to standard output with no timestamp, which is not a file Jen reads, and Jen says so.
- **The Problems inbox holds DHCPv6 clients,** keyed by DUID: a refused request, a declined lease, and a reserved address or prefix another DUID holds. The "Client had DHCP trouble" alert names the DUID. A row's buttons go only where there is an answer, and the page opens while Kea is silent.
- **A line a client wrote is no longer read as Kea's.** At DEBUG Kea prints a client's vendor class and option text as sent, line feed included, so a client could write a whole log line naming a different client. Every reader now takes its lines through one rule over the daemon's process ids, and a line naming another Kea program is no longer evidence. Forged lines that outnumber the daemon's own, or a client that knows its process id, are not seen, so Trace and Problems say that at DEBUG a line carries text the client chose.
- **A line from the future no longer ends the Problems inbox.** One line dated 2999 became the watermark and every later line was "already seen" for good. A line up to fifteen hours past the limit is an event dated now, counted once, and still alerts. **The fifteen-hour limit stays, by decision:** a Kea host further ahead is counted short, and the Problems card says so. The mark for a host that is ahead is reliable once Jen has measured that host's clock offset, not before, and a clock that steps back is under "Known at release".

### Who may see what

- **A global reservation belongs to no subnet, and the IPv6 pages, IPAM Lite and the plugins show its holder only to an account that sees every subnet.** A limited account sees such an address in IPAM Lite as **Reserved (not shown)**, and a conflict alert to a subnet-limited channel carries no hostname, MAC or DUID of the holder. Three IPv4 pages (Explain, the client page and Search) do not follow this rule, as in 7.3.2: see "Known at release".
- **The Investigation page and the Timeline judge the address typed, not only the client,** so a limited account no longer learns whose a hidden address is. Explain reads nothing of a subnet outside the caller's list, in either family, including a hidden sibling of a shared network. Safety invariants RBAC-010 to RBAC-015.
- **The Answer says when its subnet is not the one Kea selects** (both families), and a client in Kea's class DROP reads "Kea drops the packet and answers nothing".

### Imports from ISC DHCP and Windows DHCP

- **With IPv6 on a superadmin can import a `dhcpd6.conf` or a Windows DHCPv6 export** through the wizard the IPv4 importers run, with a preview that is a real `kea-dhcp6 -t` of the candidate. It brings subnets, pools, delegated-prefix ranges, hosts, the options Jen's table holds, lifetimes, shared networks and DUID classes; what is left out is a warning with its line number, with one exception under "Known at release". A reservation's own options are written to the configuration file but not to a hosts database, and the preview says so. **The Windows DHCPv6 importer has not been checked against a real export**; if you have one, read its preview with care.
- **The importers read a file the way dhcpd does,** IPv4 too: a setting written after the block it applies to is no longer lost, a quoted DUID with escapes is no longer imported as another DUID, two names that would have become one are kept apart, and a large or deeply nested file is handled. ISC's sample `dhcpd6.conf` has a pool inside its delegated-prefix range that Kea refuses, and the preview now names that subnet. An IPv4 import writes `client-classes`; the old `client-class` is refused by Kea 3.3.4.
- **An import reaches every server Jen changes.** With two writable servers and reservations in Kea's file, the subnets went to one server and every reservation of the file was lost. It is now one change set over every server that is not Read-only, and nothing is written where the servers would not take the same subnets and reservations. Classes, global options and shared networks are not part of that comparison: see "Known at release". Apply writes only to the servers its preview showed, and a plan whose subnets are written waits on `/subnets/import-waiting` with a retry, in memory, for thirty minutes, and not across a restart of Jen. Safety invariants IMPORT-001 to IMPORT-004 and IMPORT6-005 to IMPORT6-008.

### Text options and option lengths

- **A text option is sent as you typed it.** Kea reads a single-text option as a comma separated list and sends only the first piece, so a time zone or boot URL with a comma reached clients cut. Jen writes a comma and a backslash escaped in the configuration file, where Kea reads them that way, and shows the text as you typed it. A value the file holds with a bare comma is shown with a note; save it again. Hand-written options need the same escape.
- **A hosts database is different:** Kea splits the stored text on every comma and undoes no escape, so the importers send such a value as bytes. A reservation in a hosts database that 7.3.2 imported with a comma is cut, and one that 7.4.0-beta.3 imported with a comma or backslash holds the escaped text. Importing again does not repair either, since a subnet already in Kea is skipped, and Edit reservation has no field for the option. A superadmin finds the DHCPv4 ones at `/tools/explain/reservation-text`, which no page links to yet. Repair them either by deleting the subnet's reservations and the subnet and importing again, or one at a time with Kea's `reservation-update`, `"csv-format": false` and the text's UTF-8 bytes in hexadecimal as `data`.
- **One option is at most 60,000 bytes,** an IPv4 list of addresses or routes at most 255, and custom codes Kea refuses whatever the value are refused by name. The DDNS Naming form writes the D2 address only when you change it, checks the D2 port and the `hostname-char-set` pattern in Kea's own dialect, and will not turn updates on over `max-queue-size` 0.

### The seven plugins

The releases that ship with 7.4.0 are **IPAM Lite 1.10.1, Wake & Actions 1.4.1, Presence 1.4.1, Network Discovery 1.5.1, DNS Sync 1.3.4, Host Watchdog 1.3.3 and Switch Port Locator 1.2.1**. They need Jen 7.4.0 and update with Jen.

- **IPAM Lite shows IPv6 as a prefix,** never as a grid and never counted address by address: the pools, Kea's reservations and leases, and your own entries, with CSV, search, conflicts and REST routes. It now stores the family with every row, since IPv6 subnet 1 is not IPv4 subnet 1; its thirteen migrations run on an install with IPv6 off too and change no row. The address map, Next free, Mark Range and unmanaged subnets remain IPv4.
- **Wake & Actions** lists the hosts kea-dhcp6 reserves; one reserved by DUID is listed as not wakeable, and the wake itself is one IPv4 broadcast. **Presence** follows a device by its IPv6 neighbor entry and leases, and remembers a lease expiry it held back while an IPv6 lease ran (one migration in each of 1.4.0 and 1.4.1). **Network Discovery** has a passive view of IPv6 on the network and never scans a prefix.
- **DNS Sync publishes AAAA records,** a switch for each DNS server, off. It publishes addresses, never a delegated prefix, never changes a record Jen did not write, and treats a name two clients share as each client's own. The AdGuard Home side was measured against a real AdGuard Home; the Pi-hole IPv6 line format is built from documentation and has not met a real Pi-hole.
- **Host Watchdog** targets may be IPv6 addresses, and on a Jen host with no IPv6 route such a target reads "could not probe", never "down". **Switch Port Locator** keeps its last complete result when a poll does not finish, and a switch may be addressed over IPv6.
- **The newer of two copies of a plugin now runs.** A plugin once updated from the Plugins page beat the newer copy shipped with Jen, and an older reader beside IPAM Lite's IPv6 entries took them for IPv4 ones. The Plugins page says when the bundled copy is the one running. **Before going back to 7.3.2, delete IPAM entries in IPv6 subnets:** old code cannot be fixed to read them.
- **Plugin authors.** `jen.plugin_api` adds `leases6()`, `leases6_of_subnet()`, `leases6_of_duid()`, `reservations6()`, `ipv6_enabled()`, `subnet6_map()`, `subnet6_for_ip()`, `subnet6_context()`, `dhcp6_config()`, `get_accessible_subnet6_map()`, `api_key_can_access_subnet6()` and `loaded_plugins()`. The IPv6 reads raise when they could not be made or IPv6 is off, so ask `ipv6_enabled()` first. `reservations4()` and `reservations6()` take an optional `scope`, under which a global reservation comes with no name, no identifier and `withheld: True`. `PLUGIN_API_VERSION` stays 3. A plugin that stores a subnet id stores its family too.

### What an IPv4-only install sees

With IPv6 off no IPv6 row or field appears and nothing of kea-dhcp6 is read. What does change:

- **Changes to Kea:** the Live API rules, settlement and SSH read-back above, the restart button, the Move button, the lifetime edit, the stopped daemon left stopped and the investigation-logging fixes.
- **HA:** the partner-unreachable readings and alerts, and a passive-backup pair that no longer warns.
- **Access:** DDNS and D2 need every subnet, a deleted subnet's id leaves accounts and keys, the Investigation, Timeline and DHCPv4 Explain changes, and the global reservation holder in IPAM.
- **Elsewhere:** the Problems rules about client-written lines and clocks ahead, the importer fixes (with `/subnets/import-waiting` and `/tools/explain/reservation-text`, both superadmin only), stricter option and DDNS checks, the plugin loader and releases, and plugin migrations.

### Dependencies

The floors of `authlib` (1.9.11), `cryptography` (51.0.1, across a major version) and `pyotp` (2.12.4) moved. A correction to the 7.3.2 notes: an updated install does not keep its copy of Pillow, since each release gets a new virtualenv, and there is nothing to uninstall.

### What this release proves and does not

The executing pass on 7.4.0-beta.5, the code this release promotes, ran the unit suite, the browser suite, real Kea 3.0.5, 3.2.1 and 3.3.4, helper build 27 under real systemd units, an install, an upgrade and a step back from the release archive, and the investigation logging model test at 500 seeds. In 4,221 requests made as a limited account no hidden subnet was shown; a global reservation's holder on three IPv4 pages is the exception described below. Not proved: a real Windows export and ISC dhcpd itself in that pass, imports against two hosts each with a real systemd, a real clock step and a real log rotation, HA and the clock cases on Kea 3.3.4, a reboot in the middle of a restore beyond what two system scenarios cover, MySQL 8 by hand (CI's leg runs it), and the whole suite of 7.3.2 for comparison. Ubuntu 26.04 and Python 3.14 are not supported by this release; the supported systems are Ubuntu 22.04 and 24.04.

### Known at release, registered for 7.4.1 or later

The pass found no defect that the grade holds to block the release. These are what an operator would see.

- **An import can leave two servers different.** Where their files already differ in a class or a global option the imported file also has, both are written, "Import Complete" is shown, only the first server's lines are printed, and an IPv4 class of the same name on the second server is replaced. Compare those on both files before you import. The overwrite of a class by name also happens on one server, as in 7.3.2.
- **A `dhcpd.conf` that gives one address to two MACs, on one server with reservations in Kea's file,** previews green and writes the subnets, and then no reservation of the file can be added. Remove the duplicate before importing.
- **A deleted IPv4 subnet's id, used again, still grants** through a paired IPv6 subnet, an SSO subnet map or an alert channel's subnet scope. The SSO and channel parts are in 7.3.2 too. Check those three after deleting the newest subnet.
- **DHCPv4 options 43 and 150 cannot be written:** Kea refuses the form Jen uses, so an import that sets either is refused at Preview. Option 43 is the same in 7.3.2.
- **One upload open in two tabs:** confirming the first tab writes what the second one previewed. Likely in 7.3.2 too, by reading the code.
- **In an HA pair with IPv6 on and leases read from Kea, restarting only kea-dhcp6 on one server** makes the IPv6 lease pages read the server kea-dhcp4 chose: a 503 for the outage, or a short list while kea-dhcp6 is `waiting`.
- **After a Kea host's clock steps back** (daylight saving, in a log written in local time), refusals in that hour or more are not counted. This is how 7.3.2 behaves.
- **A Live API change Kea answered but could not confirm** reads "ROLLBACK FAILED", and after Settle it now finishes it the banner and a red Health row stay. The change is in place: do not undo it; dismiss the notice.
- **kea-dhcp6 on Live API, a change that adds a reservation with its own option and loses its answer,** is never settled; restore a revision from Config history.
- **A `dhcpd.conf` `group` that sets a boot file, next server or lifetimes** does not pass them to its hosts, and the page says it did. Write them on the hosts before importing. It is in 7.3.2 too.
- **A waiting import cannot be finished** after you fix the file as the page asks, or after the server list or a write mode changed; the reservations are not listed, and after thirty minutes the plan is gone. The changed-file refusal is in 7.3.2.
- **IPAM Lite can report a client with two network interfaces as in conflict with itself** when its DUID came from the other interface. Put the DUID in the IPAM entry.
- **A lost SSH answer during a restore from Config history, or an import to one server,** can leave the file changed with no notice; the next restart puts it live. Likely in 7.3.2 too, by reading the code.
- **One lost `config-set` reply can still split a pair** when Kea orders shared networks or pools differently from Jen. The IPv4 case is in 7.3.2.
- **Explain, the client page and Search show a limited account who holds a global IPv4 reservation** when it asks for the exact MAC or host name, as in 7.3.2.
- **Not built:** more than one HA relationship (the Servers page says so); HA actions for kea-dhcp6; releasing an IPv6 lease or editing an IPv6 reservation over the REST API; IPv6 "delete stale" and forecast; changing the client classes or options of an IPv6 reservation; IPv6 Next free and Mark Range in IPAM.
- **Smaller limits:** the reservation half of the Investigation page is empty, not "Not read.", when IPv6 reservations could not be read; a hand-added comment in a Kea configuration file during an investigation session fails the restore; an `option-data` list in another order than Kea's can read as a different configuration on a Live API server; IPv4 option 150 and non-ASCII text above U+00FF in options are refused or arrive wrong; a plugin's `requires_jen` cannot name a beta.

## [7.3.2] - 2026-12-09

*A PATCH to 7.3.1 on the **stable** channel (both channels are offered it). It takes the rows of the executing pass on 7.3.1 and the open rows of an outside QA ledger: Pillow is no longer installed, a second Kea server answers for the first only when it is its HA partner, and what leaves Jen as every reservation is read from Kea at that moment. It adds no migration, changes no helper build and no sudoers line, and it ships no plugin update. Nothing needs a step.*

**What an operator does or notices.**

1. **Pillow is no longer a requirement.** Its one use was the picture on the MFA enrollment page, which is now drawn as an SVG by the `qrcode` package itself. A new install does not install Pillow. An install that is updated keeps the copy it has, and nothing of Jen's imports it; `pip uninstall pillow` in Jen's virtualenv removes it if you want it gone.
2. **With two Kea servers that are not an HA pair, Jen reads the first one and no other.** When the first stops, pages say that Kea did not answer. Until now they read the second server and showed its answer as the answer: on an install that reads leases from Kea itself, the Leases page said "0 active leases". An HA pair is unchanged: a partner that answers `ha-heartbeat` stands in as before.
3. **A reservation moved from Kea's database into its configuration file by hand is in the next export and the next sync.** For up to ten seconds after such a move the CSV exports, DDNS Reconcile and what a plugin is told could leave it out, and DNS sync removed its record until the next run.
4. **A failed Kea call is no longer printed as Kea's own refusal.** A redirect, a timeout or a refused connection met while adding, deleting or importing a reservation said "Kea refused the deletion: ..." or "Kea error: ...". It now says what happened alone.

### Pillow is gone (JEN-QA-010 of the outside ledger)

`requirements.txt` allowed Pillow 12.3.0, which two upstream advisories cover (GHSA-78g4-xqwv-q3g8 and GHSA-xvh5-g6gv-559v, both fixed in 13.0.0), and Pillow 13 needs Python 3.11, which Ubuntu 22.04 does not ship: pip offers a Python 3.10 install nothing newer than 12.3.0. Jen never decoded an image with it, so neither advisory was reachable through Jen. The one use in everything Jen ships was `qrcode.make()` for the enrollment page, and `qrcode` draws an SVG with no imaging library (`qrcode.image.svg.SvgPathFillImage`, which paints its own white ground, so the code scans on the dark theme too). The page carries it as `data:image/svg+xml;base64,...` in the same `<img>`; the content security policy already allowed `data:` for images and nothing else. `requirements.txt` loses its `pillow` line and `qrcode[pil]` becomes `qrcode`. One test read a PNG's size through Pillow; it reads the PNG's own header now. A test over the whole tree refuses an `import PIL` in anything Jen ships and in any test.

### A second server answers only as an HA partner (BV24, P3, older)

`get_active_kea_server()` fell back to "the first reachable server" whatever that server was. Two servers with no HA between them have their own leases and their own files, so the second one's answer is not the first one's. The pass reproduced it on two real kea-dhcp4 3.0.5 daemons: with the first stopped, the Leases page showed the second server's empty list for as long as the first was down, with no word that it had changed servers. The fallback is now the first reachable server that may answer for the first: the first configured server itself, or a server that answers `ha-heartbeat`, which is Kea's own word that it runs HA. Anything that reads through the active server follows: the lease and reservation stores, the dashboard, Subnets, DDNS, the alert loop.

**The 7.3.1 notes were wrong about this, and this is the correction.** They said of lease-file scenario 31 of the system run "A scenario of the weekly system run was wrong, not Jen", and gave the age of a lease reading as the cause. The scenario had never passed, the twelve-second wait 7.3.1 added changed nothing, and the cause was this fallback: Jen was wrong and the scenario was right.

### What leaves Jen whole asks Kea at that moment (BV13 and BV37, P3, older; the rest of JEN-QA-006)

7.3.1 removed the count that let an answer go out while Kea was stopped. One kept fact remained: what Kea's configuration file holds is read once and kept for ten seconds. The database's half of an export is read at the moment of the export, so the two halves could be of different moments. The pass ran it with Kea up the whole time: a reservation deleted from Kea's database and written into its file, Kea restarted, and a DNS sync inside the ten seconds removed the record on both DNS servers; the next sync put it back. `refuse_if_file_may_hold()` now asks Kea each time (`host_set.config_part(whole=True)`: a reading that was kept is never the answer, a refusal that was kept still is, so a stopped Kea is not waited for once per caller), and the read that follows takes the file from that asking. This also closes the row about an export whose check and read straddled the end of the ten seconds (BV37). A form that decides on one reservation (Add, Edit, delete) still uses the reading that was kept, as before.

### A redirect is read for what it is (BV35, BV36, BV16)

Three readers of 7.3.1's new redirect sentence took it for something else. The CA rotation classified a failed probe by its words, and the sentence names "Jen's client certificate": in a recovery rotation against an address that redirects, the refusal told the operator to install the new CA on an endpoint whose only fault was its address. Both classifiers now ask `kea.is_redirect_refusal()` first. Eleven messages printed any reply that was not 0 after "Kea refused" or "Kea error"; they go through `kea.failed_call_text()`, which names Kea only when Kea answered. And the probe's advice under a redirect was "Nothing answered a version-get. Check the URL, credentials ..."; it now says the address answered with a redirect and what to save.

### The selected export is every row or no file (reader B of the pass)

`/reservations/bulk-export` caught any exception per row and went on, so a row whose read failed was left out of the file without a word. The export now ends with "Export failed. Check server logs for details." and no file.

### The notes of 7.3.1, completed (BV17, BV18)

Saving the address Kea itself answers on needs the API password typed again (a saved password is never sent to an address it was not typed for), a superadmin with a recent sign-in, and a restart of Jen; the 7.3.1 notes said only "save the address". And not "every page that asks Kea" carries the redirect sentence: the dashboard, Settings → Kea, Leases, Reservations and Subnets do; Kea Servers says "Offline", Health "no Kea server is reachable" and the DDNS page "Kea's config could not be read". `docs/upgrading.md` and `docs/troubleshooting.md` say both now.

### The README says which way a change goes (JEN-QA-009)

The feature table said subnet edits and Import go by "SSH + the Kea host helper", and the comparison table further down said over Kea's own API. Both are true of different servers: it is each server's Write mode. The feature table and the channel table now say so.

### A stable tag waits for the Kea and system runs on its own commit (JEN-QA-008)

The Kea compatibility workflow and the System boundaries workflow run weekly and on `-beta.` and `-rc.` tags, by design, so a slow scenario cannot redden a push. Nothing ran them on a stable release's own commit. From this release the builder dispatches both on the release commit and holds a plain `vX.Y.Z` tag until both are green, and the run ids are recorded with the release (`docs/RELEASE_AUDIT.md`, "The same-commit runs"; `CLAUDE.md` rule 3). Neither workflow is changed.

**Tests.** `tests/test_q274.py` (48 tests). The hand move is made in the stand-in Kea and in Kea's tables of the test database, and what a plugin is told, the CSV export and the selected export must hold the reservation. The server choice runs Jen's own client against real HTTP servers on 127.0.0.1 that answer as a Kea with and without the HA hook, one of them stopped. Against 7.3.1's code 34 of the 48 fail. `tests/test_csp.py` decodes the SVG the enrollment page carries.

**The SSO client is recorded as reviewed (BV3).** Jen's single sign-on goes through authlib, whose client follows redirects, and the whole-tree test of 7.3.1 reads only Jen's own `requests` calls. The pass ran it: the client secret is dropped on another host, and every address the client posts to is named by the identity provider's own discovery document. It is left following, on purpose, and `tests/test_q274.py` holds the list of such clients equal to what the tree imports.

**Registered, not in this release.** From the pass on 7.3.1: Watchdog's and Wake-on-LAN's pickers are empty with no sentence while Kea is stopped (BV12; the plugins' repositories); the Pi-hole branch of the DDNS lookup falls back to the older API, with the password in its query, on any failure that is not a redirect (older; no real Pi-hole was at hand to change it against); Health's time row says "Kea did not send a Date header" and an Edit says "Kea did not answer in time" for a redirect; a redirect that meets only `config-write` says "the file may not carry this change" without the reason; when an HA partner stands in, no page says which server answered. Still registered from earlier passes: BU11, BU2, BU17, BU18 and BU19. Not run for this release: a real Pi-hole, Technitium or AdGuard Home.

## [7.3.1] - 2026-12-09

*A PATCH to 7.3.0 on the **stable** channel (both channels are offered it). It closes the two older faults and the one new one that 7.3.0 listed under "Known at release", all found by the executing pass on 7.3.0-beta.8. It adds no migration, changes no helper build and no sudoers line, and it ships no plugin update. One thing may need a step: if the address you saved for Kea or for a DDNS provider answers with a redirect, save the address it redirects to.*

**What an operator does or notices.**

1. **Jen follows no redirect when it talks to Kea.** A Kea address that answers a command with a redirect (HTTP 301, 302, 303, 307 or 308) is now a failed call, with the sentence "Kea's address answered with a redirect (HTTP 307). Jen does not follow one, because the command and Jen's client certificate would go with it: save the address Kea itself answers on (Settings → Kea)." Kea never answers its own API with a redirect. A reverse proxy in front of it can, most often from `http://` to `https://`: save the `https://` address.
2. **The DDNS page's lookup follows no redirect.** With Technitium, Pi-hole or AdGuard Home as the provider, an address that answers with a redirect gives "Lookup failed: the DNS server answered with a redirect (HTTP 307). Jen does not follow one, because the provider's password or token would go with it: save the address the server itself answers on (Settings → Kea → DDNS)."
3. **With Kea stopped, the reservation CSV exports, DDNS Reconcile and the plugins' read of reservations refuse on every install that reads reservations from Kea's database**, with the sentence that Kea did not answer. Until now an install whose configuration file held no reservation at the last read went on, and that is the usual install. Start Kea and they answer again; nothing needs fixing in Jen.

### Jen's requests to Kea follow no redirect (BU5, P2)

`requests` follows a redirect by default, and Jen's Kea client used the default. The pass measured what that meant on a real TLS server: on a 307 or a 308 from the configured Kea address the whole command went to the address the answer named (a `config-set` carries Kea's database password in its body), Jen presented its client certificate there, and that server's answer was returned as Kea's, so a `config-set` could be reported as done by a server that is not Kea. Only the configured Kea address can send the redirect, which is why this was a P2 and not a P1. It is older than 7.3.0 and is in 7.2.2 as well.

Every request to Kea now goes through one function, `kea._post`, which sends with `allow_redirects=False` and raises `KeaRedirect` on a 3xx. `kea_command` answers it as it answers a Kea that did not answer: `result` 1, the sentence above, and `"transport": "error"`, so a change over the API is not reported as refused by Kea and a reservation read says it could not be made. The probe of an address that is not saved yet (Settings → Kea → Probe, the setup wizard's Connect step) returns the same sentence, and the clock check reads no `Date` header from a redirect. The sentence names the code and no address.

### The DDNS page's lookup follows no redirect (BU20, P2)

The lookup on the DDNS page asked the provider with `requests`' defaults too. With Pi-hole, a 307 or a 308 on the sign-in sent the Pi-hole password to the address the answer named, and a redirect after the sign-in sent the session id. This is the fault 7.3.0-beta.8 closed in DNS sync and Presence, in Jen's own code. It is older than 7.3.0 and is in 7.2.2 as well.

All five requests of the lookup (Technitium, Pi-hole's sign-in, its records, its older API, AdGuard Home) are sent with `allow_redirects=False` and pass through `_no_redirect`. A redirect on the Pi-hole sign-in ends the lookup: the older Pi-hole API, which carries the password in its query, is no longer tried after one.

### A file that cannot be read may hold a reservation (BU10, P3, new in 7.3.0-beta.8)

On an install that reads reservations from Kea's database, Jen also asks Kea whether its configuration file holds reservations. When Kea did not answer, the CSV exports, DDNS Reconcile and the plugins' `reservations4()` refused only if the last good read had shown at least one reservation in the file. The pass ran the sequence that count cannot see: a file read with none in it, a reservation moved from Kea's database into the file, and Kea stopped before Jen read the file again. DNS sync then removed that reservation's record on both DNS servers until Kea answered.

The count is gone. `kea_store.refuse_if_file_may_hold()` refuses whenever the file's reservations cannot be read, which is what it already did after a restart of Jen and on every install with a reservation in the file. This takes back one sentence of 7.3.0-beta.5, "a MySQL install keeps exporting with Kea stopped": an export or a sync that cannot know it is whole is not made.

### The notes of 7.3.0-beta.8 corrected (BU21)

Two statements of the 7.3.0-beta.8 notes were incomplete or wrong, and 7.3.0's "Known at release" already says so for the second. Of Jen's requests to Kea the notes said the sign-in header is dropped on a different host and a 307 or 308 sends the body again; they left out that Jen's client certificate is presented to the second address and that its answer is taken as Kea's. And "Jen's own outbound requests were read for the same fault and none changed" did not cover the DDNS lookup. This time the reading is a test: `tests/test_q273.py` walks the product tree and fails on a `requests` call that does not say `allow_redirects=False`, and on any `urlopen` or `build_opener`, unless it is on a reviewed list with the reason. Three calls are on the first list (the plugin registry, a plugin's download and the update check), and none of them sends a credential.

**Tests.** `tests/test_q273.py` (71 tests, no database) runs the Kea client and the lookup against real local servers: server A answers each of the five redirect codes to another host, another port and another path, and server B records what reaches it, which must be nothing. Against 7.3.0's code 67 of them fail. The tests that pinned the count were changed with it (`tests/test_q269_n.py`, `tests/test_q272.py`), and its line is gone from `tests/test_cache_resets.py`. Registry: KEASTORE-025 is new and KEASTORE-018 is amended.

**A scenario of the weekly system run was wrong, not Jen.** Lease-file scenario 31 asked the Leases page within a second of stopping Kea, and a reading of the leases may be ten seconds old by design (`snapshot.MAX_AGE_S`), so the page could rightly show the reading it had. It was red on the weekly run of 2026-12-08 and on a second run of the same commit. It now waits twelve seconds before it asks. Tests only.

**Registered, not in this release.** From the same pass: on a pair of Kea servers whose configuration files hold different reservations, a failover reads the surviving server's file as every reservation (BU11, read from the source, not run); DNS sync reads a 200 answer that is not the DNS server's JSON as an empty server and adds every record again (BU17); Switch Port Locator treats a walk that was cut short as a whole one (BU18, not reproduced); DNS sync's row names three sources when one failed (BU2); Watchdog counts an exception of its own as "no answer" (BU19). The four plugin rows need plugin releases. Not run for this release: a real Kea behind a redirecting proxy, a real Pi-hole, Technitium or AdGuard Home, and a TLS server that asks for a client certificate (the pass's own cell for that is the control).

## [7.3.0] - 2026-12-06

*Stable. Everything below shipped beta-first between 2026-12-01 and 2026-12-06.*

**Beta history:** 7.3.0-beta.1, 7.3.0-beta.2, 7.3.0-beta.3, 7.3.0-beta.4, 7.3.0-beta.5, 7.3.0-beta.6, 7.3.0-beta.7, 7.3.0-beta.8.

7.3.0 lets Jen run against a Kea that keeps its leases and reservations anywhere Kea can: in MySQL, in PostgreSQL, in a lease file, in its configuration file, or in a hosts database Jen has no account on. Every read and write of them goes through one door in Jen's code, a reservation is named by the same key on every store, and the bundled plugins ask that door instead of reading Kea's MySQL tables themselves. It also makes the changes Jen sends to Kea safer: a restart Kea did not survive is rolled back, restarts are paced so that systemd does not stop Kea, an HA pair is handled as a pair, and a reservation is read, changed and put back in one store. An operator on 7.2.2 upgrades the normal way, `sudo ./install.sh` on the new tarball or the in-app updater. Three migrations (41, 42 and 43, each adding a column or an index, none touching a row) run by themselves. There is no helper build, no sudoers line and no setting to touch, and an install whose Kea keeps everything in MySQL has nothing to do. `docs/upgrading.md` walks through what you may notice.

### What an operator does or notices on the upgrade

- **On the usual install, nothing.** If Kea keeps its leases and reservations in its MySQL database and its configuration file holds no reservation, every page reads the tables as before.
- **Releasing a lease deletes it.** Release and bulk release used to set the lease to state 1, Kea's "declined", which kept the address out of the pool until the old lease ran out and put it on the Problems page. They now delete the lease, on every install. A release is refused for a client reserved by its client identifier as well as by its hardware address.
- **Reservations in Kea's configuration file are shown.** Kea reads them beside its database; Jen now lists them with a "config file" badge, counts them, marks their clients Reserved and finds them in search, DDNS Reconcile, the IP map, the alerts and the REST API. Saving one applies Kea's whole configuration, which answers no DHCP request for a moment (about half a second with 50,000 leases, up to two seconds with 200,000).
- **An install with no Kea database works.** The setup wizard's database fields are optional, Leases, Reservations, Reports, the alert loop and the REST API read from Kea itself, and Settings → Kea has a "Where Kea keeps its data" card. Health says which hook library Kea needs.
- **Every restart in File mode takes about three seconds longer.** After a restart Jen asks the unit's state three times in three seconds; a unit that is not active is a failed restart and every server is put back on the configuration it had.
- **A reservation's page is at `/reservations/edit/<key>`**, where the key is the subnet id, the identifier's type and the identifier (`30~hw-address~aabbccddeeff`). A bookmark to the old numbered address is redirected. Scripts that post `host_ids[]` must post `res_keys[]`.
- **The CSV export of reservations has two more columns at the end**, `identifier_type` and `identifier`. A script that checks the header line is affected; one that reads columns by position up to `notes` is not.
- **A CSV import goes through Kea** where the install has a hosts database: each row is Kea's own `reservation-add`, and a refused row is named with its line.
- **A plugin that reads Kea's MySQL tables itself gets a chip** on the Plugins page on an install that reads half of Kea's data from Kea, and Health has a row that names it. Update the bundled plugins you use (see "The seven plugins").
- **A DNS server or a Presence endpoint that answers with a redirect is a failure.** If the address you saved is `http://` and the server sends every request on to `https://`, save the `https://` address.
- **The Users list has a Last sign-in column, the audit log exports as CSV, and Add Reservation has Use next free.** The sign-in page, the MFA challenge and the forced password change page have Jen's new look, with Settings → Appearance → Login Page.
- **Health has new checks:** "Where Kea keeps its data", "Reservation notes", "Leases Kea stops on", "Kea pair" and "Plugins read Kea's data through Jen".

### One door to what Kea keeps

Every statement over Kea's tables moved into `jen/services/kea_store/sql_engine.py`, each with its text unchanged, and two records written from the unmoved code (117 lease captures, 89 reservation captures) pass on the moved code on MariaDB 10.11 and MySQL 8. A second engine sits behind the same door: Kea itself, asked through its lease commands hook (`libdhcp_lease_cmds.so`) and its host commands. A whole-tree test reads every Python file under `jen/` and `plugins/` and refuses a statement over Kea's tables outside the door. Safety invariants KEASTORE-001, KEASTORE-002, KEASTORE-004 and KEASTORE-006.

Which engine reads is a function of `jen.config` alone (`[kea_db]`), never of what Kea answers: the same file gives the same pages with Kea down. Kea's answer is a test of a change, never the choice. Of Kea's `lease-database` and `hosts-database` sections Jen keeps the type and nothing else, because they carry the database's password.

- **Leases from Kea.** One client's or one address's leases are asked for by key. Every list and count comes from one reading of all leases, kept for ten seconds and read in pages of 1,000. `lease4-get-all` is never sent: on kea-dhcp4 3.0.5 and 3.2.1 a large page limit grew with its square and a limit of a million stopped a daemon answering. "Delete stale" is one `lease4-del` for each lease, since Kea has no all-or-none; if Kea stops answering part way, the page says how many were deleted and the audit row carries `Stopped=1`.
- **Changing where leases are read.** The card's "Check and save" reads the leases from Kea once for "Kea itself", or reads the lease table and asks Kea where its leases are for "Kea's database", and saves nothing when the check fails. A superadmin, with a password confirmed in the last ten minutes; one audit row.
- **A lease that stops Kea.** kea-dhcp4 3.0.5 and 3.2.1 abort when `lease4-get` or `lease4-get-page` returns a lease whose hardware address is NULL in MySQL. Where `[kea_db]` names a database Jen counts such rows before every lease command and, with one present, does not ask Kea and says so with the query that finds the rows. Safety invariant KEASTORE-014.
- **A blank `[kea_db] host` means no Kea database.** PyMySQL read a blank host as `localhost`, so every earlier release dialed Jen's own machine. A `jen.config` edited by hand to a blank host with Kea's database on Jen's own machine needs `host = localhost` written.
- **A thread holds one connection of a Kea pool**, and no wait for one lasts past 20 seconds. Before, ten requests at one slow moment of Kea's database could take every connection and each wait for one more, so that every page that reads Kea's database stopped until Jen was restarted. The default of 8 threads did not reach it; `[server] threads` of 10 or more did.
- **A page that could not read Kea says why**, with the sentence of the store, on the Leases page, Subnets, Devices, search, the dashboard and the DDNS, Reports and About pages. The REST API answers 503 with it.
- **A hung Kea costs one wait.** Jen asks each server once with a ten-second timeout and remembers a server that did not answer. A bulk release of 50 against a hung primary took 904 seconds before.

### Reservations, wherever Kea keeps them

Kea keeps reservations in two places at once: its configuration file (global ones and each subnet's own) and a hosts database. Jen read the second only, and only from MySQL.

| `[kea_db]` says the reservations are | Kea's configuration file holds | The pages are answered from |
|---|---|---|
| in the database | no reservation, or Kea did not answer | the table's own SQL |
| in the database | one or more | the table read whole, plus the file's |
| not there, or no database | anything | the file's, plus a hosts database asked through Kea when Kea names one |

Where a client is reserved in both, Kea uses the file's reservation. The list shows the database's too, marked "not used by Kea", and every count and every "is this client reserved" answer leaves it out. A hosts database Jen has no account on, PostgreSQL included, is read and written through Kea and needs the host commands hook.

- **A reservation's name is its key** (`kea_store.reservation_key`), the same on every store; it was Kea's row id, which exists on one store only and changes at every edit. Edit, delete, bulk delete and bulk export are addressed by it, and an edit changes no part of it. **Migration 42** adds `reservation_notes.res_key` and its unique index and lets `host_id` be empty; **migration 43** adds `reservation_notes.matched_on` and widens `res_key` to 532 characters, so that identifiers of 129 to 255 bytes have a key. Notes written before are matched to their reservation's key once, when they are next read, and again when `[kea_db]` later names a different database; a note whose reservation is gone is kept and counted by Health.
- **A reservation by client identifier, DUID, circuit id or flex id is edited and deleted as what it is.** Before, Kea was asked for a reservation by hardware address made of the identifier's first six bytes, so the delete failed with "not found" and the edit stopped there, or acted on an unrelated reservation.
- **Writes.** In a hosts database a reservation is written by Kea's host commands, sent from one module that names the `database` target on every command and never `memory`. In the configuration file it is a change of Kea's configuration through Jen's own change set: planned, tested, written, verified, recorded as one revision in Config history and put back on a failure, on every server and in either write mode. An import or a bulk delete is one such change however many rows it carries. An Add at an address, or for a client, that already has a reservation in the same subnet is refused before Kea is asked, on every install, except where Kea's `ip-reservations-unique` is `false`. Safety invariant KEASTORE-021.
- **An Edit of a database reservation is one `reservation-update`**, read from Kea first so that classes and options the form does not show are kept. It no longer deletes the reservation and adds it again, which removed the reservation after the page said "not changed" when Kea answered the delete late, and lost one of two reservations at one address. Where Kea would refuse the write, Jen refuses before sending anything and says which to remove. Kea's own defect is that `reservation-update` removes a row it then refuses to write; Jen cannot fix it.
- **The restore of a `kea-api` export acts on the hosts database only.** A client that is also reserved in the configuration file is no longer taken for the database's row, and a lost reply is counted as "not known" with the advice to restore the file again.
- **Identifiers are compared as Kea reads them.** A hand-written `1:2:3:4:5:6` is the same reservation as the `01:02:03:04:05:06` Kea runs (`kea_config_edit.identifier_bytes`), and a file in ISC's spelling is no longer taken for "not what Kea runs". The registry has KEASTORE-022 for this.
- **The reservation record of the CSV export** keeps a reservation by its identifier's type, and a reservation with no address (a hostname or a class only) is no longer read as 0.0.0.0.
- **The cost of the reservations list where reservations are in both places** is a read of the whole `hosts` table for a page: 125 ms at 10,000 reservations, 1.7 s at 100,000. Keep the reservations in one place above about 10,000.

### An answer that could not be read is never "none"

Kea's configuration file holds reservations, and `config-get`, which reads them, can fail for a moment. A function that needs the file's reservations to decide or to change something now refuses with the store's own sentence when it cannot read them (`kea_store.require_config_rows()`); a function that only shows a list shows what it has and says that the file's reservations are missing.

- **Refused:** delete, bulk delete and REST delete of a reservation, the Add form, the REST create, the import, a subnet delete where the subnet might hold reservations in the file, and a release of a lease ("Jen could not tell whether this client has a reservation").
- **Said, with what is known:** search, the dashboard, the REST reservation and subnet routes (`"incomplete": true` and `"warning"`), Investigate, Trace, Timeline and Explain, the client page's DNS tab, and the Doctor and Health, which say the reservation checks did not run.
- **Left as it was:** the stale-reservation alert, the alert cycle's reading, the lease-history snapshot and the Problems sweep. A device first seen in a cycle that could not read the reservations is announced by the first cycle that can, once.
- **The CSV export and the DDNS reconcile** refuse when this process last saw at least one reservation in the file, or has not read it yet. When the last good read showed none they go on, so a MySQL install keeps exporting with Kea stopped.

### Changing Kea's configuration safely

- **A restart Kea did not survive is a failed change.** `systemctl restart` exits 0 when the unit was started, and a configuration that `kea-dhcp4 -t` accepts can still be refused by the daemon a moment later; systemd then starts the unit again until its limit and leaves it `failed`. After every restart Jen asks the unit's state at 1, 2 and 3 seconds, and a unit that is not active ends the checks with "<unit> did not stay running after the restart (systemd says: <state>)", which the change set treats as any failed restart: every server is put back and restarted on the configuration it had. A check that could not be asked leaves the restart successful and adds one warning. A Kea host on the legacy path, with no helper, gets no check. Safety invariant TXN-005.
- **Restarts are paced.** In 7.3.0-beta.4 every save of a reservation in the file was a restart on a server in File mode, and a run of six within ten seconds left the unit `failed` with no DHCP, since systemd refuses a sixth start. `kea_host.service_action` now sends at most four restarts to one daemon of one server in eleven seconds; a fifth waits for the oldest to leave the window and is never refused, since a rollback must restart. A restart in the first eleven seconds of a Jen process waits as well, since Jen keeps no count across its own restarts. A change that waited says so, on every route that restarts a daemon.
- **An HA pair whose leases are read from Kea is handled as a pair.** A release deletes the lease on every server, and names a server that did not answer, since Kea's servers copy leases to each other and a deleted lease can come back from one that missed the delete. Health has a "Kea pair" check. A configuration change is applied to one server, and the next waits (at most 15 seconds) until the first reports a state it rests in, because a `config-set` puts a server in WAITING for about two seconds with no DHCP from it and two at once left a pair with none for 4.5 to 6.5 seconds. The lease list is still one server's.
- **The starter `kea-dhcp4.conf`** writes a lease file and the three command hooks when no `[kea_db]` host is named, and lists `libdhcp_mysql.so` when a MySQL database is. The page says a passed test does not start Kea.
- **A scheduled backup** whose Kea part fails no longer writes a status longer than the column holds, and an install with no Kea database has an export of Kea's reservations as Kea gave them (`kea-api`, version 1), a backup of them and a restore. What needs Kea's MySQL tables (migrating Kea's database, the repair of identifiers, restoring a raw-table export, exporting the lease table) says so where it is not available.
- **The Kea logging card** proves a change by either of the lines it can ask for and says what it read. A logger entry named `commands` or `dhcp4`, or one that diverts nothing, no longer gets a working change put back, and a stopped daemon behind a Control Agent is told as not answering.

### The seven plugins

Six of the seven bundled plugins read Kea's MySQL tables with their own statements, so on an install whose Kea keeps its leases in a file, or its reservations in its configuration file or in a database Jen has no account on, they showed nothing or failed. They now call `jen.plugin_api`, which has these names: `leases4()`, `leases4_of_subnet(subnet_id)`, `leases4_of_mac(mac)` (hex with `:` or `-` between the bytes, or with nothing between them), `reservations4()` and `leases4_of_macs(macs)` (the leases of several clients from one read, which takes one statement for every 500 addresses on MySQL). `PLUGIN_API_VERSION` stays 3. A read raises `StoreUnavailable` or the database's error and never answers an empty list, and `reservations4()` answers every reservation or an error: on an install that keeps reservations in both Kea's MySQL tables and its configuration file, a plugin's list fails while Kea does not answer, and after a restart of Jen until Kea has answered once. No bundled `plugin.py` names `lease4`, `hosts`, `get_kea_db`, `kea_db` or `ACTIVE_LEASE4` any more. Safety invariants KEASTORE-023 and KEASTORE-024.

- **A manifest may say `"kea_stores": ["sql", "api"]`**, or `[]` for a plugin that reads nothing of Kea's. A manifest without the key is read as `["sql"]`. The chip and the Health row are a warning, never a refusal to load.
- **Where a client is reserved in both Kea's database and its configuration file,** DNS sync replaces the database row's record with the file's hostname, and the file's reservations, global ones included, also reach Network discovery, Watchdog and Wake-on-LAN.
- **DNS sync 1.2.1** stops a sync whose leases, reservations or IPAM entries could not be read, and changes nothing, where before a source it could not read was taken for an empty one and the sync removed every record it had put on the DNS server. It stops on a saved subnet selection that is damaged (the settings form cannot save one; a row changed by hand or by a restore could hold one). IPAM Lite not being installed is still "no entries".
- **DNS sync and Presence follow no redirect.** Each opens every request with an opener whose redirect handler refuses; a 3xx answer is a failed call, with the sentence "The DNS server answered with a redirect (HTTP 302). Jen does not follow a redirect: check the server's address." (Presence says "The endpoint" and the sink's address), and the `Location` value is put in no message and no log line. Before, the request was sent again to wherever the answer pointed, with its sign-in: AdGuard Home's `Authorization: Basic`, Pi-hole's session id, or a Presence sink's `Authorization: Bearer`. This is older than 7.3.0 (dns-sync 1.0.0 to 1.2.0 and presence 1.0.0 to 1.3.0, on 7.2.2 as well) and needs the configured server, or something on the path to it over plain `http://`, to answer with the redirect.
- **Presence 1.3.1 follows hundreds of clients at the cost of one read.** Measured on the test machine (MariaDB, 10,000 current leases, 1,000 followed clients of which 100 hold a lease), one `leases4_of_macs` took 0.012 s where 1,000 reads of `leases4_of_mac` took 2.86 s. It marks nobody away while Kea's leases cannot be read.
- **The releases are** dns-sync 1.2.1, ipam 1.9.0, network-discovery 1.4.0, presence 1.3.1, switchport 1.1.7, watchdog 1.2.0 and wol 1.3.0. The six that read need Jen 7.3.0 (`requires_jen`); switchport reads nothing of Kea's and still runs on Jen 5.68.0. The copies that ship inside Jen are these releases; a copy you installed from the registry is updated on Settings, Plugins as before. Update Jen first on a box that runs a beta of 7.3.0: any beta satisfies `requires_jen: 7.3.0`, and a plugin release on an earlier beta fails each read with a logged import error.
- **A third-party plugin that reads Kea's tables** keeps doing so, with the chip. Jen cannot move its statements.

### What the pages and the log gained

- **Last sign-in.** Migration 41 adds `users.last_login_at`, written when an account completes a sign-in (the password alone, the second factor or single sign-on, not an API key's request). It shows a dash until the account next signs in.
- **Export CSV** of the audit log, `GET /settings/logs/export`, with the page's filters, 100,000 rows at most, newest first; a cell that would open as a formula starts with a single quote. Each export is an audit event, `EXPORT_AUDIT_LOG`.
- **Use next free**, `GET /reservations/next-free?subnet_id=N`: the lowest free address inside a pool of the subnet, not the network or broadcast address, with no lease that has not expired and no reservation of any kind in any subnet, in the file included. Nothing is reserved until the form is saved.
- **"Reserved" means reserved by hardware address** on Leases, Devices and the dashboard; a client-id, circuit-id, flex-id or DUID reservation with the same bytes no longer marks another client Reserved or blocks its release. A restricted account counts a reservation in a subnet of its own that `[subnets]` names, and Kea's global ones. A single release of a reserved client is refused, as the bulk release already did.
- **The sign-in pages** have Jen's new logo on a dark card over a waterfall of ones and zeros, which stands still for a browser that asks for reduced motion. A logo uploaded under Branding is shown there too, and the button's text is near-black or white, whichever reads better on the accent.
- **About** draws a numbered list in a change log entry as a list and leaves out a lead-in that is only tracking codes.
- **The role-only route refuses a single sign-on account**, whose role the identity provider writes again at the next sign-in.
- **The Problems sweep** waits for the card's read of the log, and the first sweep after a start may fire up to 240 seconds late and still run.
- **Health no longer says "Kea database: FAIL"** on an install that has none; the check is skipped with the reason.
- **Jen's own tests** that let a broken product pass each have a test that fails when the mutation is applied. The compatibility test now pairs reservation lists by identifier, and the five keys Kea writes into every option of a reservation are recorded for Kea 3.0, 3.2 and 3.3.

### Dependencies

`requirements.txt` raises three floors: gunicorn 27.0.1, paramiko 5.1.0 and PyMySQL 1.2.4. `cryptography` 51.0.0 was published on 2026-12-02 and is what a new install and an upgrade get. It refuses to read a certificate whose name is written as a NumericString that holds letters, or as an IA5String that holds a non-ASCII letter, so a CA made by hand with such a name is "not a certificate" to Jen where OpenSSL 3 still accepts the first kind. Jen's own CA is never written so.

### What this release proves and does not

Each beta but one had an executing pass before its archive went to review (7.3.0-beta.6 had none, by decision, and the pass on 7.3.0-beta.7 covered both), and 7.3.0-beta.7 had an independent review whose five findings are closed in 7.3.0-beta.8 with controls that reproduce them on 7.3.0-beta.7. The pass on 7.3.0-beta.8 found no blocking defect: two P2 and a few smaller rows, which are under "Known at release". The changes were run with nothing faked against real kea-dhcp4: leases in MySQL and in Kea's own file (3.0.5), a lease with no hardware address (3.0.5 and 3.2.1), a restart Kea refused on real systemd (3.0.5 and 3.3.4) (7.3.0-beta.5 said "Kea restarted", left the unit `failed` and kept the new file; the release answered 400 in 17.8 seconds, rolled back, and the unit was `active` on the old file), the reservations in both stores with every host command and both targets (216 cells on 3.0.5, 3.2.1 and 3.3.4, MySQL and PostgreSQL), and an HA pair of two Kea 3.0.5 servers. The lease with no hardware address stops 7.3.0-beta.2 and is refused here. The plugins were run in their own harnesses against the release before as a control, and over real local HTTP and HTTPS servers for the redirects. Not shown: Kea 3.3.4 in an HA pair, a real AdGuard Home or Pi-hole, MySQL 8 for every cell of the passes (CI's legs run it), a plugin's page in a browser on an install that reads from Kea, and the upgrade from 7.2.2 on the test machine for the last beta.

### Known at release, registered for 7.3.1 or later

The passes and reviews of the betas found no blocking defect in a supported configuration. These ship next as a patch or later. The first four are from the pass on 7.3.0-beta.8, and each is planned for 7.3.1.

- **Jen's own requests to Kea follow a redirect.** On a 307 or 308 from the configured Kea address the command's body (a `config-set` carries Kea's database password) is sent to the address it names, Jen's client certificate is presented there, and that answer is taken as Kea's. Only the configured Kea address can send the redirect, and it is older than 7.3.0 and in 7.2.2 as well. Planned for 7.3.1.
- **The DDNS page's lookup with the Pi-hole provider follows a redirect and sends the Pi-hole password with it.** A 307 or 308 on the sign-in sends the password to the address it names. This is older than 7.3.0 and in 7.2.2 as well. The statement in 7.3.0-beta.8's notes that Jen's own outbound requests were read for this fault and none needed a change was wrong for this one. Planned for 7.3.1.
- **On an install with reservations both in Kea's MySQL tables and in its configuration file, DNS Sync can remove a record until Kea answers.** When Jen last read the file with no reservation in it, a reservation is then moved into the file and Kea stops before Jen reads it again, DNS Sync removes that record until Kea answers. It needs a file last seen empty, a move and a stop in one short window, and the record comes back on the next good sync. Planned for 7.3.1.
- **Both P2 rows above are also in 7.2.2**, so they are not new in this release. Planned for 7.3.1.
- **The plugin queue waits**: the rows of the audit of the plugins on 7.2.0 for Switch Port Locator (two of them P1 rows), DNS sync, Presence and Wake-on-LAN, and its P3 rows. They are older than 7.3.0 and are in 7.2.2 as they are here.
- **A plugin's needed names are not checked when it is loaded**, so a plugin release can be installed on a beta that lacks a name it imports. No stable release is affected.
- **After another tool's `config-set` and `config-write`, every Live API write with SSH is refused until Kea restarts**: the file-time check reads the change as Jen's file having moved.
- **A start limit used up by starts Jen did not send** (a person's, a second Jen's, systemd's own) cannot be seen by Jen, and a unit already `failed` needs `systemctl reset-failed`, which only a helper build could send. A Kea host on the legacy path has no hold check.
- **The starter configuration on Kea 3.2 and later** is refused at `-t` for its clear-text control-socket password, with or without a database. Jen's preview shows the refusal and keeps "Write this config" disabled, so nothing is written that cannot start; what starts there needs the password in a file on the Kea host, which is a helper op.
- **On the usual install with Kea stopped, a release of a lease is refused** with "Jen could not tell whether this client has a reservation", where 7.3.0-beta.4 deleted the lease by SQL.
- **Two servers with no HA make "Kea pair" warn permanently**, only one server of a real pair configured in Jen leaves the partner holding the lease, and the lease list is one server's after a link cut where both say `partner-down`.
- **On MySQL a release deletes the row by SQL** and does not send `lease4-del`, so Kea's own per-subnet lease counter is not lowered until Kea recounts. The alert loop with a missing lease commands hook logs one error a cycle and runs none of the conditions after its lease block; Health and the Leases page say which hook.
- **`/leases?minutes=N` shows no lease**, and a lease that never expires is not counted as current when read from Kea's database.
- **The import into the file through `reservation-add` is not atomic**, an import into the file is quadratic in CPU (190 seconds at 20,000 rows), and a hung Kea costs ten seconds for each remaining row.
- **A refusal sentence shown to a restricted admin can quote a hidden subnet's value**, and a File-mode Edit on two servers writes server 1's reservation over server 2's.
- **Kea 3.0 can stop answering DHCP after a refused `config-set`** while its lease file cleanup runs. This is Kea's defect and Jen cannot fix it; the line Jen shows says to save again in a minute or restart Kea.
- **The helper.** No helper build is in this release. Three things only a build would close are unchanged: `reset-failed` for a start limit used up by starts Jen did not send, the control-socket password file on the Kea host, and a host-side check after a restart.
- **IPv6** needs Kea's MySQL database in 7.3.0, and the four reads of the plugin API are IPv4, as every bundled plugin is.

## [7.2.2] - 2026-11-27

*A PATCH to 7.2.1 on the **stable** channel (both channels are offered it). It fixes two things 7.2.1 itself broke in the Kea logging card, found by the executing pass on 7.2.1, and three smaller rows of the same pass. It adds no migration, changes no helper build and no sudoers line, and nothing needs a manual step.*

**What an operator does or notices.**

1. **A busy Kea server can change where it writes its log again.** In 7.2.1 a server that wrote more than about 150 log lines a second had every change to a file put back, with advice to check that the file is writable. Jen read only the last 60 lines of the file after asking Kea for its line, and the line had already scrolled past. Jen now reads the last 1000 lines, the most the Kea host helper returns.
2. **A logger entry of its own for `kea-dhcp4.commands` or `kea-dhcp4.dhcp4` no longer gets a working change put back.** In 7.2.1 such an entry (a higher severity, or an output of its own) kept the line Jen asked for out of the file. Jen now reads the configuration and asks for the line of the logger that has no entry of its own. When the commands logger has one, the line at INFO and DEBUG is the one ERROR line 7.2.1 already writes at WARN and ERROR, `DHCP4_PARSER_FAIL ... jen-log-proof-...`, from a configuration test Kea refuses and does not apply. When both have one, Jen asks for no line: a file Kea created proves the change, and a file that was already there is put back with that reason.
3. **The message of a change that was put back says what happened.** A daemon that stopped answering is told that kea-dhcp4 did not answer, not to check the file. A line that was not found says how much Jen read ("the last 1000 lines of the file, on any of 5 reads"). A put-back that found the previous logging already in place says so.
4. **Words a script may match changed:** the second sentence of a log output change that was put back, as above; the audit note of a change proven or left unchecked because of logger entries of their own reads "a logger entry of its own" where it reads "severity FATAL" for a severity.

### The line Jen asks for (BM1, BM3)

7.2.1 replaced "who wrote this line?" with a line that carries a value Jen sends to the running daemon after the change. That closed every way past the proof the earlier passes had found, and it opened the other direction: two ordinary setups in which Kea wrote the line and Jen did not see it.

- **A busy server (BM1, P2).** Each try asked once and then read the last 60 lines of the file over SSH. With more than 60 lines written in between, the asked line was never among them, on all five tries. Measured by the pass on kea-dhcp4 3.0.5 and 3.2.1: put back 20 times of 20 above about 150 lines a second, proven every time at 100 and below; 7.2.0 proved every one. `LOG_OUTPUT_TAIL` is now 1000, which is the cap of the helper's `tail-log`, and a test holds the two numbers together. Run again on this release against both versions with nothing faked: proven 10 times of 10 at INFO and 10 of 10 at DEBUG under the same flood, and every time at 20, 50, 100 and 200 lines a second. A server that writes more than 1000 lines between the request and the read is still put back, and the message now says that this is one of the two causes.
- **A logger with an entry of its own (BM3, P3).** Kea writes the unknown command's line with its `kea-dhcp4.commands` logger and the refused configuration test's line with `kea-dhcp4.dhcp4`. `kea_config_edit.logger_proof_ask` chooses between them from the configuration: the command when the severity is INFO or DEBUG and no entry is named `kea-dhcp4.commands`, else the configuration test when the severity is ERROR or lower and no entry is named `kea-dhcp4.dhcp4`, else no line. Jen does not model what such an entry does to its logger; an entry of that name is enough to choose the other line. With no line to ask for, the change is judged the way FATAL and NONE already are. Run against kea-dhcp4 3.0.5 on both transports and 3.2.1: of the pass's five setups three are proven and two (severity WARN with an entry for `kea-dhcp4.dhcp4`) stand on the file Kea created; an entry with no outputs for either logger is proven; entries for both stand on the file Kea created.

### Smaller rows

- **BM9:** at FATAL and NONE, a change that stands unchecked recorded a read of that server's log without looking at the read it had just made, so Health and the dashboard could show a missing file as read until the next sweep. The read is recorded only when it found the file.
- **BM10:** `_ask_for_a_line` now returns whether the daemon answered, so the put-back's cause tells "kea-dhcp4 did not answer" from "the line was not found". The change set's own lines each end as a sentence before the next one starts. A put-back that changed nothing no longer says "was put back".
- **BM2:** INV-017 said that a line a forwarder copied from the journal proves nothing. That is true when the change drops the journal. When it keeps the journal beside the file, the line Jen asks for is written to the journal too, and a program that reads the journal, rewrites that line into Kea's default pattern and appends it to a file Kea cannot write proves the change. Kea then still logs to the journal, so this never ends with Kea logging nowhere. The registry, the admin guide and the function's own description now say this. The rule is not changed in this release.

**Tests.** `tests/test_q253.py` (58 tests) drives the real `change_log_output` against the stateful stand-in Kea over real HTTP; against 7.2.1's code 53 of them fail. The stand-in's Kea host now routes a line by its logger's own entry, as the pass measured a real Kea to do. The older tests that pinned the old sentence and the old number were changed with them (`tests/test_q249_a.py`, `test_q250_a.py`, `test_q251_a.py`, `test_q252_b.py`).

**Registered, not in this release.** From the same pass: the rule for the journal case above (BM2); the source test of the commit rule does not see a commit wrapped in a `try` of its own (BM4); a password that holds an unencoded `/` survives in the support bundle's text (BM5, older); the migration audit rows name `system` (BM6); the restore tool's put-back leaves plugin tables a failed restore created (BM7); a migration's progress stream can time out while the worker goes on (BM8); wording of an import in which every part failed (BM11); nine sentences of the 7.2.1 notes (BM12); About's rendering of the newest entry (BM13); the model walk never chooses the file alone (BM23); the first single sign-on sign-in after a link also sets the role (BM27). Not measured: real DHCP traffic at DEBUG, Kea hooks and an HA pair, a Control Agent in front of the daemon, Kea 3.3.

## [7.2.1] - 2026-11-25

*A PATCH to 7.2.0 on the **stable** channel (both channels are offered it). It carries what the two reviews of 7.2.0-beta.9 found and 7.2.0 listed under "Known at release": Opus's executing pass (BL1 to BL32) and the independent review (four findings, R1 to R4). It adds no migration, changes no helper build and no sudoers line, and nothing needs a manual step.*

**What an operator does or notices.**

1. **A change of where Kea writes its log is proven by a line Jen asks for.** After the change Jen sends the running kea-dhcp4 one request that carries a value made for that change, and the change stands only when a line with that value is in the new file. You will see that line in Kea's log: at INFO and DEBUG it is `COMMAND_RECEIVED Received command 'jen-log-proof-...'`; at WARN and ERROR it is one ERROR line, `DHCP4_PARSER_FAIL ... jen-log-proof-...`, from a configuration test Kea refuses and does not apply. If something watches Kea's log for ERROR lines, it will see one for each such change.
2. **At severity FATAL or NONE Jen cannot ask Kea for a line.** A change then stands only when Kea created the file, or when the logger already named the file and the change takes no output away. Anything else is put back, with the reason: choose a file name that does not exist yet, or set the severity to ERROR or lower first.
3. **The SSH card on Settings → Kea saves again when a stored Kea log path is one the rule refuses** and the field is hidden. The page no longer posts a value it did not show, and the save leaves that value as it was.
4. **Linking a restricted account to single sign-on says what follows.** The question, the confirmation and the audit row now say that the account gets the subnets its groups map to at its next sign-in through the identity provider, and every subnet when no Subnet Mapping is set.
5. **A Kea or Jen migration whose commit was not confirmed says so.** It no longer says the target was rolled back. Every failed migration now writes an audit row, `DB_MIGRATE_FAILED`.
6. **An import or a restore in which one part failed is recorded as failed.** The audit action is `DB_IMPORT_FAILED` with the number of parts. A snapshot that could be put back only in part after a failed Replace is reported as not put back, and the snapshot is kept.
7. **The support bundle masks the query values and the fragment of every address, also inside a sentence.**
8. **Words a script may match changed:** seven hints in Health's JSON (`fix_hint`) are now sentences; the audit detail of an SSH card save may read `log_path=kept`; the `LINK_SSO` audit detail is longer for a restricted account; the sentences of a log output change that was put back.

### The proof asks the daemon, and no longer judges the file

Four passes in a row found a way past the proof of a log output change. "The file grew" was satisfied by any writer, "a new line of Kea's shape" by an imitation, "a line with the running daemon's process id" by a program that copies kea-dhcp4's own journal lines into the chosen file (BL1, P2) and by a writer that reads the process id (BL16, R4). Above INFO the proof fell back on the file's history and accepted one line of Kea's shape from any process (BL2), or put back a change that worked (BL3). Each of these asked who wrote a line, which a file cannot answer.

The proof now asks something the daemon can answer. After the change is in force Jen makes a value for it (`jen-log-proof-` and 32 random characters) and sends it to the running kea-dhcp4: at INFO and DEBUG as the name of a command Kea does not know, which Kea logs and refuses; at WARN and ERROR as an unknown key of a configuration test, which Kea logs as an error, refuses and does not apply. The change stands when a whole line of Kea's own pattern with that value is in the file. A line from before the change, a line of a second daemon, an imitation and a forwarded journal line do not carry the value, and when the new output is a file Kea cannot write, the line exists nowhere to be copied from. Measured on kea-dhcp4 3.0.5 and 3.2.1: both requests leave the running configuration as it was.

- **BL1, BL16, R4:** closed by the value. The process id, the `status-get` request and the comparison with the file's earlier lines are gone.
- **BL2:** at WARN and ERROR the daemon is asked like at INFO, so there is no "not checked" result there. At FATAL and NONE the branch that accepted "the file already holds lines kea-dhcp4 wrote" is removed.
- **BL3:** a file with a log pattern of its own is proven at ERROR. At FATAL it is put back, by decision, with advice that works.
- **BL9, BL14:** a put-back says what Jen did and read ("Jen asked kea-dhcp4 on ... to write a line to ... and did not find it there"), never what Kea did. A failed `status-get` no longer matters.
- **BL10:** when the daemon does not answer after a change that failed part way, the card and the audit row say that Jen could not ask what it writes to now.
- INV-017 in `docs/SAFETY_INVARIANTS.md` states the rule and its assumption: the proof needs Kea's default line pattern, which the card's own file output always has, and it does not defend against a process on the Kea host that can read Jen's requests.

### A commit that was not confirmed is never a rollback (R1, P2)

This is the third return of one finding. 7.1.0 fixed the Jen import, 7.2.0 a plugin's commit, and the review found the same shape in the two migrations. So the rule is now held for the whole tree: a commit is never inside the `try` whose handler rolls back, removes what the run wrote or says so. A test walks every Python file under `jen/` and `plugins/` and refuses one that does.

- **Kea migration:** a commit that raises is answered with "the database did not confirm the commit, so the outcome is not known". No rollback and no delete is sent after it.
- **Jen migration:** the tables the run created are removed on a new connection, and the sentence that says so is used only when the removal ran. When it did not, the tables are named and the outcome is called unknown.
- **The page and the audit log:** Settings → Databases → Migrate shows the sentence of a refusal and of an unknown outcome, and every failed run writes `DB_MIGRATE_FAILED`.

### One status for the result of an import (R3)

`import_status` reads the result of an import as `ok`, `partial` or `unknown`, and every caller that records or reports success asks it: the import page, the put-back of the snapshot after a failed Replace, and the restore tool's rollback. A plugin whose migrations could not be replayed, or whose rows were rolled back, used to be audited as `DB_IMPORT`.

### One mask for every string of the support bundle (R2, P2)

Every string of the bundle now goes through the function that masks each address inside a text: its user name and password, every query value and the whole fragment. Before, a string that was not itself an address lost only its user name and password. The bundle's README names the two additions. Not masked, and registered: a path and query printed without a scheme, as a library's error message can print one.

### Smaller fixes

- **BL4:** the SSH card (above).
- **BL6:** the single sign-on link (above). Linking and signing in behave as before.
- **BL11:** the last test of `test_form_submit_progress.py` that could fail by timing is rewritten as its three neighbors were.
- **BL12:** every Health hint is a sentence; seven were page names that read as a bare line since 7.2.0.
- **BL13:** the Doctor's note about a log pattern with no date links to the Kea logging card and says who can change it.
- **BL15:** on a phone the Kea logging card's radios sit beside their labels.
- `CLAUDE.md` rules 3 and 12 agree with the delegation paragraph under rule 1.

### What this release proves and does not

The log output proof was run with nothing faked against kea-dhcp4 3.0.5 and 3.2.1 on Live API and File over SSH, with 7.2.0 as the control: the forwarder, the writer that knows the process id and the unwritable file above INFO are proven on 7.2.0 and put back here. The database rows were run against a real MariaDB with a connection that applies a commit and then loses its answer. Not shown: a Control Agent in front of the daemon, Kea 3.3, Debian's own Kea package, an HA pair, a real phone.

### Registered, not in this release

- An account scoped to a subnet that Jen's subnet map does not name sees "Reserved" on Leases with a link that opens an empty list (BL5). A hostname shared with a second client's IPv6-only reservation still reads "More than one client uses that hostname" for an unrestricted account (BL7). A DUID reservation with the bytes of a hardware address counts as that client's reservation on Leases and Devices and not on Investigate (BL8). Each changes a definition on several pages and ships with a beta.
- A path and query printed without a scheme inside an audit detail, an alert error or a Health line is not masked in the support bundle.
- The restore tool with `--lenient-plugins` ends as restored when a plugin's part failed, as documented.
- The two Kea behaviors the proof rests on are measured by hand and are not yet rows of the Kea compatibility suite. If a later Kea stops logging them, every change is put back; none is proven falsely.

## [7.2.0] - 2026-11-25

*Stable. Everything below shipped beta-first between 2026-11-19 and 2026-11-24.*

**Beta history:** 7.2.0-beta.1, 7.2.0-beta.2, 7.2.0-beta.3, 7.2.0-beta.4, 7.2.0-beta.5, 7.2.0-beta.6, 7.2.0-beta.7, 7.2.0-beta.8, 7.2.0-beta.9.

7.2.0 gives each person their own navigation, lets Jen read and change where each Kea writes its log, and is the release in which every page was looked over on a running install at four widths, in all seven themes and as three kinds of account. It also closes a way to make an API key or an account wider than the boxes ticked, tells an account restricted to some subnets nothing about clients outside them, keeps the sign-in factors of unchanged accounts through a restore, and carries a release of each of the seven bundled plugins. An operator on 7.1.0 upgrades the normal way, `sudo ./install.sh` on the new tarball or the in-app updater, and has nothing to do afterward. One migration (40, a new table) runs by itself; there is no helper build, no sudoers line and no setting to touch. `docs/upgrading.md` walks through what you may notice, beta by beta.

### What an operator does or notices on the upgrade

- **The top row can hold your own pages.** Each person keeps up to five favorites after About and picks up to four pages for the phone's bottom bar, under Customize navigation in the account menu. The five fixed items never move.
- **Settings → Kea has a Kea logging card**, for a superadmin. It shows where each running kea-dhcp4 writes its log and changes it to the system journal, a file Jen can read, or both. The "Kea log path" field on the SSH card is shown only while a server's logger names no file.
- **An API key or an account with no subnet ticked is refused.** It used to be created with every subnet. All Subnets alone makes an unrestricted key or account; All Subnets beside a subnet is refused too. Keys and accounts that exist are not changed: look over Settings → API keys once if keys were made from that form with nothing ticked.
- **For a single sign-on account, Subnet Access is not edited in Jen.** The identity provider sets it at every sign-in (Subnet Mapping under Settings → Access & Security → Single Sign-On).
- **An account restricted to some subnets sees Kea's global reservations mark a lease or a device Reserved**, as they always did on Investigate, and is told nothing about a reservation in a subnet it may not see.
- **Subnets is a list**, one row per subnet that opens in place. The palette menu is named Display and has a Compact row height. Settings pages show their group's pages as tabs and have a Find a setting box.
- **The dashboard opens with a Needs attention card** when there is something in it, and Health lists failures and warnings first, each with a short Fix link to a page that account may open.
- **A restore in replace mode says what it does to the tables that hang on the accounts** before you choose it, and afterward names each table that changed.
- **Presence sends new traffic from the Jen host:** one empty UDP datagram (port 9) to the leased address of each tracked device it did not see, at most 64 a pass, only on a network the host is on.
- **Wake & Actions spells "favorite" the American way everywhere**, its three form addresses (`/favorites/...`) and two audit actions (`WOL_ADD_FAVORITE`, `WOL_DELETE_FAVORITE`) included, and calls its own list saved hosts. Audit rows written before keep the old action names. Presence and Wake are on the Management strip.
- **The bundled plugins are** IPAM Lite 1.8.6, Network Discovery 1.3.7, Host Watchdog 1.1.5, DNS Sync 1.1.6, Switch Port Locator 1.1.6, Wake & Actions 1.2.1 and Presence 1.2.10.
- **The Docker image installs `iproute2`.** The Problems sweep runs for the first time 45 seconds after Jen starts.

### Your own navigation

A page that lives two clicks down, a plugin's page under Network above all, had no shorter way to it. The right end of a section's tabs carries one button for the page being shown, Add to top row or Remove from top row, and it stays in view while the tabs scroll under it. Customize navigation shows both lists with the same controls: add from every page you can open, move up, move down, remove, reset to default. The phone's bar always ends in More, so nothing becomes unreachable, and the favorites are the first group of the More menu.

The choice is stored per account in a new table, `user_nav`, so it follows a person across browsers and devices. It is a list of shortcuts and never access: a stored page is shown only when it is one of the pages that account may open now, by role, by subnet scope and by which plugins are enabled. A page that stops resolving is skipped and comes back with the page unless its address changed in a release; Reset removes what cannot be shown. A row that cannot be read is the default navigation and a log line.

The top row runs from the window's left edge to its right edge at every width, with the section tabs starting under the logo, and keeps one position on every page. When it is short of room it gives way in steps: favorites show their icon alone, About is in the Account menu, the Getting started pill shows its icon alone, and then favorites leave from the right one at a time and come back in a wider window. A favorite is drawn muted like the fixed items until it is the page being shown. A section is lit for every page its strip marks, and a plugin that names `management` in its manifest is on the Management strip.

### Kea logging, from Jen

A Kea installed from ISC's packages logs to stdout, which systemd keeps in the journal. Jen reads Kea's log as a file, for the Problems inbox, Trace and Explain, so on such a host the inbox was empty because it was blind, and Jen could only print lines to paste into `kea-dhcp4.conf`. The card shows, for each server, what the running daemon answers: where it writes its log, which file Jen reads and the severity. A form changes it to one of three choices: "Logging to the system journal (Kea's default, not readable by Jen)", "Logging to file (Readable by Jen)" and "Logging to the system journal and to file (Readable by Jen)", the last so that journalctl or whatever collects the journal keeps seeing Kea's log. Kea creates the file itself, as its own account. The change is one change set for that one server over the write mode it already has, with the preflight, the configuration history and the audit row every change has. No helper operation is added.

Kea accepts a file it may not write and then logs nothing anywhere, so a change is proven or put back:

- **The proof is a line of this kea-dhcp4.** After the change Jen asks the daemon `status-get`, whose answer carries its process id, and reads the file's last lines before and after. Only a new line in Kea's own shape that carries that process id counts. A daemon that does not say its process id has proven nothing.
- **A quiet logger.** A logger at WARN or above, or NONE, writes no line for a command. There a file that was not there before the change and is there after it was made by Kea, and the change stands. A file that was already there proves nothing and the previous logging is put back, with the advice to choose a file name that does not exist yet. A change that takes an output away stands unchecked only when the file already holds lines of Kea's shape; a change that takes nothing away stands on the name.
- **One change of a server at a time.** From its first read to its last write a change holds that server. A second save, and turning investigation logging on for it, are refused for those seconds. Turning investigation logging off, the sweep and the Kea host's own restore are never held back. The card refuses while an investigation session is on or unresolved.
- **What is recorded.** A change Kea accepted and Jen put back writes its own audit row, and so does one that failed part way and could not undo itself, with what Kea writes to at that moment. A change that stands on a file is recorded as a read of that server's log, so Health's "Problems inbox sweep" row and the dashboard follow at once.

A server Jen cannot change (Write mode Read-only, or File over SSH with no SSH) shows what the daemon says, no form, and why. The Doctor no longer reads Kea's empty pattern, which is its dated default, as a pattern with no date. An admin keeps the Doctor's and Health's notes about the logger, which say whose card it is, and is handed no link to it.

### What an account is given and told

- **Never wider than the boxes ticked.** On the API key form, and on Add User and Edit User, an empty selection was read as every subnet. The route is older than the checkboxes. It is refused now, and the subnet lists are checkboxes on all three forms. An alert channel's subnet list is unchanged: it is a delivery preference, and nothing selected there still means every subnet.
- **One rule for "this client has a reservation".** An account that sees every subnet counts every IPv4 reservation; a restricted account counts the ones in its own subnets and Kea's global ones; an IPv6 reservation is never an IPv4 one. Leases, Devices, the dashboard, the Reserved filter, bulk release and the stale-reservation alert all ask it. A hostname search by a restricted account no longer answers "More than one client uses that hostname" because of a client it may not see, and a DHCPv6 reservation for the same hardware address no longer makes Leases fail for such an account.
- **Links follow the account.** Health, the Doctor, the Devices row menu and the Settings pages hand an account no link or control its role or its subnet scope refuses. A refusal names the fixed part of the page's address and never the words typed after it.
- **Users.** A superadmin can save their own Edit User dialog. A stored subnet list that cannot be read is shown as no subnets, where a save used to widen it. For a single sign-on account the role is put back before the subnets are read, and a save keeps the stored subnets whatever is posted.
- **A row's own action works on Leases, Devices and Reservations.** The bulk form wrapped the whole table, so a row's Release lease was posted to the bulk route and answered "No leases selected." The server also refuses a bulk release of a lease the page disables the box for.

### Restore, import and migration

- **A replace restore of the accounts keeps what belongs to accounts that did not change.** Nine tables hang on the accounts: the MFA tables, passkeys, saved searches, dashboard layouts, saved navigation and API keys. When the file does not carry one of them, each row gets what its own foreign key says, and only where the account is no longer the same one (its id is gone, or holds a different username): eight tables lose that row, and an API key is kept with its creator cleared. A table the restore left unchanged does not have its dependents touched. If you ran a replace restore of `users` on 7.2.0-beta.2 from a file that lacks those tables, check Settings → API keys and each account's MFA: that beta emptied them, and this release does not bring them back.
- **The plugins after a lost commit are still restored**, each on a connection of its own, and an import whose last plugin commit was not confirmed is audited `DB_IMPORT_FAILED`.
- **A Kea migration that could not be undone does not say it was**, when neither the rollback nor the delete of the copied rows is confirmed. One case is left and is named under "Known at release".
- **The support bundle masks what Config history masks** under an address key and in `config.ini.redacted`: every query value and the whole fragment. Text is named under "Known at release".

### Every page, looked over

- **Keyboard and dialogs.** The Display menu, the Account menu and every row's action menu open with Enter or Space, move with the arrow keys and close with Escape. One focus ring is drawn on every control. Add User and Edit User are real dialogs that open again with what was typed when the server refuses them. A confirmation's button says what it does. Small targets are at least 24 px, and 27 kinds of control that had no name a screen reader could say have one.
- **Colors.** Button text, muted text, banners and badges read at 4.5:1 or better in all seven themes; white on the main button was 1.6:1 in High contrast. Phosphor and Ember have a warning color of their own, and every message carries an icon for its kind. A browser test measures it in each theme on every push.
- **The Display menu** lists the install's default theme once, follows the operating system with Match My System, shows a sample of each theme, and has Display Times and Table Rows sections.
- **Layout.** Nothing overlaps or runs off the page at the four widths: the setup wizard's command sits in a box that scrolls with a Copy button, the 404 page is drawn inside Jen, and on a phone the setup tables, the API documentation and verification enrollment fit. A long hostname, device name or audit detail is cut at its column with its whole text in the tooltip. The four lists use up to 1,800 px of a wide monitor and drop the columns that matter least in a narrow one. A relative time reads the same at every width, with the exact time in its tooltip.
- **One name for one thing.** "Reserved" is said only of leases. The second sign-in step is Multi-Factor Authentication everywhere, the verbs are sign in and sign out, and the role is written Superadmin. Counts agree with their noun in 119 places. Every Save on a settings page names what it saves.
- **Pages redrawn.** Subnets (four subnets took 2,486 px and take about 280), Settings' tabs and "On this page:" line, the plugin manager, and Reports, whose charts fit their axis to the lines with the pool as a dashed line. Add Reservation shows the subnet's range and pools, Edit Reservation has a Delete button, the audit log filters by action, user and day, and About shows the newest release's first paragraph with the rest behind More.

### The seven plugins

Each plugin page shows a Getting started card in place of an empty table and names its buttons the way Jen's own pages do. Every plugin keeps `requires_jen` 5.68.0 and has no migration.

- **Host Watchdog 1.1.5.** A 5-minute target is checked every five minutes; it was checked every second tick and called down after twenty minutes where the page says ten. A probe that could not be made is "could not probe" and not a host that is down. A label with `&` or `<` no longer stops its own alert.
- **Network Discovery 1.3.7.** A scan that cannot read what it is judged against ends as an error that names the read, before nmap runs, where it used to send Rogue Device alerts. The page and the scan agree on which hosts are known.
- **IPAM Lite 1.8.6.** One run with the Kea database away no longer announces every conflict again, an alert is sent only after its record is stored, and nothing is decided from a lookup that failed. A conflict alert is delivered whatever the device calls itself. No link the page builds opens more than 256 addresses of a collapsed run.
- **Presence 1.2.10.** A device on the Jen host's own network is asked before it is called offline. No device is counted as missed on a pass whose lease lookup or whose own probe failed, and with more than 64 unseen devices each is asked in turn.
- **DNS Sync 1.1.6.** A record you made by hand is left alone when Jen wanted the same one, and Preview says which record goes and which record on the server is switched off.
- **Wake & Actions 1.2.1.** A wake says where it went and that a directed broadcast arrives only if a router forwards it. The audit row names how and by whom. A wake whose saved settings could not be read is refused.
- **Switch Port Locator 1.1.6.** The page changes only. Its poller is named under "Known at release".

`jen.plugin_api` offers `safe_text(value)`, which escapes one device- or operator-supplied value before it goes into an alert.

### Smaller fixes

- **Edit Subnet works when Kea sets no timers.** With no `renew-timer` or `rebind-timer` on the subnet or globally, a valid configuration, the page's script failed whole and the subnet could not be edited from Jen. The same lines are in 7.1.0 and earlier.
- **The sign-in page that was open too long** answers with the sign-in page again, a fresh token, the username kept and one sentence, where it gave a 403 with no way forward. The refused token is still refused and nobody is signed in by it.
- **An HA answer of another shape ends nothing** in the three readers 7.1.0 did not reach; one of them is called from inside the alert cycle.
- The plain-text part and the subject of an alert email show what was typed. The dashboard's Needs attention card shows Health's own pool line when Health fails on a pool the card does not cover. Devices' IPv6 view no longer stops its script. An audit filter for the last day of the year 9999 is ignored.

### What this release proves and does not

Each beta had an executing pass before its archive went to review, and 7.2.0-beta.9 had an independent review. The Kea logging card was run with nothing faked against kea-dhcp4 3.0.5 and 3.2.1, on Live API and File over SSH, under gunicorn with its own scheduler: an imitated line, a second daemon, lines from before a restart and every `status-get` fault are put back. The access rules were run through the real routes as six accounts. The look over the pages was a browser tour at four widths in seven themes as three accounts, repeated on the fixed tree. An installed 7.2.0-beta.8 was upgraded to beta.9 with `install.sh` on Ubuntu 24.04. Each plugin fix was run in its own harness against the release before it as a control. The System boundaries suite ran on 7.2.0-beta.9, the same product code. Not shown: a Control Agent in front of the daemon, Kea 3.3, Debian's own Kea package, an HA pair, `kea-dhcp6` on the logging card, which says nothing about it, a real phone, and a Cisco switch for Switch Port Locator.

### Known at release, registered for 7.2.1

The reviews of 7.2.0-beta.9 found no blocking defect and these, which ship next as a patch.

- **The Kea logging card assumes the file is written by Kea alone.** A program on the Kea host that copies kea-dhcp4's journal lines into the file you then choose, a file Kea cannot write, satisfies the proof, and Kea is left logging nowhere. So does any writer that puts the daemon's process id into its lines.
- **Above INFO, a change that drops the journal for a file Kea cannot write stands unchecked** when the file holds one line of Kea's shape from any process, and the card says it did not check. A working change to a file with its own log pattern is put back at ERROR and FATAL, with a sentence that says Kea added no line when Jen could not have read one.
- **A stored Kea log path outside `/var/log` blocks every save of the SSH card while the field is hidden.** It can be there from before 5.69.0 or from an edit by hand. Correct `dhcp4_log_path` under `[kea]` in `jen.config`.
- **A restricted local account that is linked to single sign-on gets the identity provider's subnets at its first sign-in**, every subnet when no Subnet Mapping is set, and cannot be narrowed again from Edit User. Set a Subnet Mapping before linking such an account.
- **Settings → Databases → Migrate can say the target was rolled back after a commit whose answer was lost.** The rows may then be on the target. The page shows only that it failed and no audit row is written for a failed migration. Look at the target before running it again; a second run is refused by the rows that are there.
- **A Jen import in merge mode with a plugin whose migrations or rows failed** shows the red line on the page and is recorded in the audit log as `DB_IMPORT`.
- **The support bundle masks the user name and password of an address inside a sentence and keeps its query values and fragment.** If an audit detail, an alert or a Health line on your box could quote an address that carries a token, treat the bundle as a secret.
- Losing SSH or the Kea daemon inside the seconds of a proof leaves the unproven output, and the card and the audit row say so. The two peers of an HA pair may log to different places and no check says so. Switch Port Locator's poller (a device seen on two switches, a walk cut short, an empty walk) is one piece of work for its own release. Held by decision for a later release: a last sign-in column on Users, an export of the audit log, and a "Use next free" button on Add Reservation.

## [7.1.0] - 2026-11-19

*Stable. Everything below shipped beta-first between 2026-11-13 and 2026-11-19.*

**Beta history:** 7.1.0-beta.1, 7.1.0-beta.2, 7.1.0-beta.3, 7.1.0-beta.4, 7.1.0-beta.5, 7.1.0-beta.6, 7.1.0-beta.7, 7.1.0-beta.8, 7.1.0-beta.9, 7.1.0-beta.10, 7.1.0-beta.11.

7.1.0 is the release in which Jen's own box has no sudoers entry: a restart, an update and a plugin install need no `sudo`. It also rebuilds the certificate upload around what a client does with a chain, makes the HA failover alert one that is delivered or retried, lets the Kea export pick its tables, and makes an import say what is known when it fails. An operator on 7.0.x upgrades the normal way, `sudo ./install.sh` on the new tarball or the in-app updater, with the one exception for Ubuntu 22.04 named below. It adds no migration and no helper build, and no setting has to be touched. `docs/upgrading.md` walks through what you may notice, beta by beta.

### What an operator does or notices on the upgrade

- **On Ubuntu 22.04, upgrade to this release once with `sudo ./install.sh`.** The Restart button, Update Now and plugin installs from the page did not work on 22.04 in any release from 5.17.0 to 7.0.1: systemd 249 gives Jen's sandboxed unit the no-new-privileges flag, and `sudo` refuses to run under it. Ubuntu 24.04 is not affected. From this release none of the three needs `sudo`, so they work on both.
- **`/etc/sudoers.d/jen` is removed, by the upgrade itself.** Nothing is asked of you. Health has a new check, "Update and plugin triggers", that says whether the two units that replace it are watching and what to run when one is not.
- **If you ever uploaded a file that holds a private key in the certificate or CA bundle field (a combined PEM, for example): upload the certificate once more after this upgrade, and treat that key as one any local account on the Jen box could read. Replace the key and its certificate when you can.** Earlier releases wrote the whole field into `certificate.crt`, `ca_bundle.crt` and `combined.crt`, which any local account can read. This release writes only the certificates there, and one upload cleans the files and the kept copies an earlier release left. It does not look at the files on disk until you upload.
- **A certificate upload that an earlier release accepted may be refused**, each time with a sentence that says why: an expired or not-yet-valid certificate on the chain, an intermediate that does not say it is a CA, an intermediate that names a different signing key, a certificate request, a block under a PEM label that is not exactly `CERTIFICATE`, more than twenty certificates, or more than a million characters. Nothing is changed by a refused upload.
- **`sudo ./install.sh` on a new tarball upgrades the Python dependencies.** It used to keep any dependency that satisfied its floor at the version first installed. A box that was only ever upgraded by hand will see its dependencies move on this upgrade. When the package index cannot be reached the step keeps the installed versions and prints a warning, so an upgrade without a network still completes. `--repair` runs the same step; `--configure` does not touch the dependencies.
- **Config history shows `#********` where an address had an anchor.** Everything after the `#` of an address is masked, and so is the value of every query parameter. The cost is the anchor of a link to a manual.
- **The HA failover alert is retried until a channel takes it and survives a restart of Jen.** It is sent once. Two changes nobody was told about are announced as one.
- **Settings → Databases → Export: the Kea card has one tick box per table.** On both cards, and on the import confirmation page, nothing ticked is nothing exported or restored.
- **The bundled IPAM Lite is 1.8.2**, with an address map on the subnet page.

### Jen's own box has no sudoers entry

The file gave the service user three passwordless root commands: restart Jen, start the update unit, start the plugin-install unit. Jen needs none of them. A restart is Jen stopping its own process; `jen.service` has `Restart=always` and systemd starts it again. An update and a plugin install are each an empty request file in `/run/jen`, a directory only the service user can write, and two new systemd path units (`jen-update.path`, `jen-plugin-install.path`) start the same root units as before. The root script is the same file with the same checks; what changed is how it is asked. A sudoers line and a path unit express the same thing: the service user may ask for one fixed action and may pass nothing. The sudoers line needed a setuid program and a file root must keep byte-identical to its call sites. The path unit needs neither. What the service user loses is `sudo` itself: `sudo -n` as the service user now answers that a password is required.

The upgrade converts the box by itself. `sudo ./install.sh` installs the two path units and removes the sudoers file once systemd says both are watching. A box updated with **Update Now** is updated by the earlier release's root script, which knows nothing of path units; the new `jen.service` installs them itself, as root, before Jen starts, and removes the grant. The grant is removed after its replacement works, never before. Docker installs are unchanged.

The root script stops when the request file that started it cannot be removed. A rollback of an update reloads systemd for a restored path unit as it does for a restored service unit. When gunicorn cannot load and Jen runs on its fallback server, a restart ends Jen's own process and systemd, or the container's restart policy, starts it again. `jen/services/privileged.py` is the one place that asks; `tests/test_sudoers_command_matching.py` holds that no `sudo` string for Jen's own box exists outside it, over the whole tree, and CI's install and upgrade-from-stable jobs assert no sudoers file, both path units watching and a request file consumed.

### The certificate upload judges what a client would

Settings → Security accepted a valid certificate under an expired intermediate, the usual shape of a pasted `fullchain.pem`, and restarted Jen into an HTTPS every browser refuses. The upload now does what a browser does: a TLS handshake, in memory, between the uploaded material and a verifying client.

- **Every certificate of the chain is judged**: validity, CA flag, path length and signature. The top of the chain is chosen by which certificate signed which, never by the order of the paste, and the chain is accepted when a client that holds any top of the upload accepts it. A refusal about a date names the certificate: `"CN=..." expired on 2026-11-09`. An expired certificate that is in the upload and on no path decides nothing.
- **The box's own CA store answers one question: whose key signed the top of the upload.** A `fullchain.pem` from a public CA carries no root, so its intermediate is judged against the root the box holds. When the box trusts a certificate of the issuer's name and none of that name signed the top, the upload is refused with a sentence that names both certificates. A property of the box's own copy of an issuer that can differ between copies (its dates, its serial, its path length) is not read: a root renewed under the same key is accepted.
- **An intermediate that does not say it is a CA is refused, and so is one that names a different signing key** by its key identifier.
- **A block under any PEM label that names a certificate and is not exactly `CERTIFICATE` is refused**, with the command that converts it. A certificate request is refused with what to upload. A certificate whose only extended key usage is `anyExtendedKeyUsage` is refused with the purpose sentence.
- **The size and count are judged first.** More than twenty distinct certificates, or more than a million characters, is refused before anything is written, loaded or parsed, and each uploaded file is read up to its bound and no further.
- **An uploaded certificate is written as Jen read it.** Jen writes out again the certificates it read, each as a plain PEM block, and judges, loads and writes that one text. A CA bundle with a space or a word before a `-----BEGIN CERTIFICATE-----` line is accepted and served whole; it used to be judged and not served.
- **A private key in the certificate or CA bundle field reaches no certificate file.** Only the certificates are written to `certificate.crt`, `ca_bundle.crt` and `combined.crt`; the key goes to the key file alone. An upload also cleans what it leaves: the `.prev` copy of each of the three files holds only the certificates Jen reads in it, a copy that holds none is removed, and a `ca_bundle.crt` that the upload did not write is removed. The earlier key is kept in `private.key.prev`, with the mode the key file had. If a copy cannot be cleaned, the certificate is still installed and the page and the audit log name the file.
- **Removing the certificate removes the kept copies first**, the private key's among them. Removing it when none is installed does nothing; it used to record a removal and restart Jen.

What stays outside, stated: the signature of the top certificate of an upload whose issuer neither the upload nor the box holds is not checked. That is a private CA, and the root is the client's; paste the root with the chain and it is judged. A certificate in the box's store that OpenSSL does not count as a CA is not one the box trusts. A self-signed certificate and a certificate uploaded alone are accepted as before.

### Settings → Databases

- **Export.** The Kea card has the Jen card's shape: an All box and one tick box per table (`hosts`, `dhcp4_options`, `dhcp6_options`, `ipv6_reservations`, `lease4`). The four reservation tables are ticked when the page opens; `lease4` is not, because a lease is a snapshot. Tick it and the reservations and a lease snapshot go in one file. Nothing ticked is refused on both cards; unticking every box on the Jen card used to export every Jen table, the users and sessions among them. A table named twice is exported once, and a name Jen does not have is refused. A request that posts `group=` is answered as before, and a scheduled backup still saves the reservations, never leases.
- **Import.** No ticked table restores nothing and says so; it used to restore every table of the file, in replace mode the users among them. A table name the file does not carry is refused before anything runs. An import mode the page does not offer is refused; any value but `replace` used to be a merge. A Kea file is restored whole or not at all: a table that cannot be read stops the import and everything is rolled back. Every way an import ends leaves an audit row.
- **A commit that was not confirmed is not called a rollback.** When the commit of an import itself fails, the page, the log and the audit log say that the outcome is not known and that the data should be looked at before importing again. No rollback is claimed and none is sent. A failure before the commit is reported as rolled back, with the audit row "rolled back; nothing was changed". This covers a Kea import, the core tables of a Jen import in merge mode and each plugin's rows. A Jen import in replace mode restores its own snapshot.
- The Export and Recovery tabs render when Jen's database is away. The same import confirmation sent twice is "Import session expired" where it was an error page.

### Alerts and HA

- **The HA failover alert is delivered or retried.** It was the one alert of the background loop whose result nobody read: a failover whose channels all failed was never tried again, and one that happened across a restart of Jen was never announced. It now goes through the same stored state as `kea_down`. A state that went back before anybody was told is not announced; both changes are in the event timeline. A failover seen while Jen's database is away is announced when it is back. A heartbeat that names no state is ignored, and a row of the record that cannot be read is logged and started again.
- **A failure inside the HA check does not end the alert cycle.** The check has a handler of its own: whatever it raises is logged with its name, and the servers still to be checked, the lease passes and the certificate conditions run. An `ha-heartbeat` answer that is not a JSON object, or whose state is not a string, is logged by the name of its type and read as no state; Jen's Kea client returns a failure for any answer that is not a JSON object, to every caller. One shape is not covered and is named under "Known at release". A real Kea sends none of these shapes.
- **An e-mail channel stored by a very old release does not keep its password across a weaker wire.** A channel row with no STARTTLS setting at all is sent over verified STARTTLS, and the edit form now reads the row as the sender does, so unticking STARTTLS asks for the password again.
- An ntfy channel whose stored topic is `.` or `..` is not a destination and its send fails with a sentence. A stored ntfy address with a user name and password in it no longer replaces the channel's token with them.

### What a page shows of an address

Config history, the Kea configurations a person reads and the readiness sentence under Settings → Kea use one masking rule. The user name and password of an address of any scheme are removed. The value of every query parameter is masked and its name is kept: a signed address carries its secret under any name. A token with no parameter name is masked whole. Everything after `#` is masked, because a bearer token and a bare base64 string have no shape an anchor lacks. An address in the middle of a sentence is treated like one that is the whole value, and the text after it is kept, so two revisions that differ only there are shown as different. This is the masked copy only; the configuration itself is never written from it.

Stated limits: an address ends at white space, so a query written with a literal space in it is masked up to that space, and text joined to a fragment with no space (a closing bracket, a comma) is masked with it. What the support bundle keeps is named under "Known at release".

### Kea hosts and configuration

- **A Kea server without the helper can take a config push again.** On a host with no `jen-kea-helper`, every config test and every config push failed before it wrote anything, since 5.1.0: the script Jen sends carried the config as Python source, and JSON's `true`, `false` and `null` are not Python. The script now reads the config as JSON.
- **A rollback that got no usable answer is STATE NOT KNOWN.** When the helper ran and its answer could not be read, or a restore did not answer, the page said the new entry was still in the config. Which config the file holds is not known then, and the page says that. This holds for a rollback that writes the earlier config back, one that removes a file, and a direct-socket setup on one server.
- **The hand-offs 7.0.0 left open are decided, and none moves** (`docs/ARCHITECTURE.md` 3.3 has the reasons). Investigation logging still writes the file, the direct-socket setup, DHCPv6 and DDNS (D2) stay on the file path, and the readiness check does not write.
- **Turning investigation logging on is refused on a server whose Write mode is the API when the daemon runs a change its file lacks, or cannot be asked.** Turning it on makes the daemon re-read its file, and such a change was lost at that moment. The refusal comes before anything is written and says why the daemon could not be read. Turning logging off, the automatic restore and every other write are never held up.
- Settings → Kea says "expired 12 days ago" beside an expired certificate, where it printed a negative number of days. The Docker image names `ca-certificates`, which the certificate check reads.

### What this release proves and does not

Each beta had an executing pass before its archive went to review, and 7.1.0-beta.5, 7.1.0-beta.10 and 7.1.0-beta.11 had an independent review. The certificate upload is tested with minted chains against a real local TLS server as the oracle. The import's commit was run over a real TCP connection to MariaDB with the reply cut. The alert loop and the Kea client were run against real local HTTP servers. The path units were verified on a real Ubuntu 24.04 box: an upgrade over a 5.67 install removed the grant and started both units, and a request file written as the service user started each root unit. The System boundaries suite ran on 7.1.0-beta.11, the same product code. Not shown: a real HA pair, a commit that a real server answers with an error, a browser's own encoding of a certificate upload, and DHCPv6 or D2 over the API.

### Known at release, registered for 7.1.1

The reviews of 7.1.0-beta.11 found no blocking defect and these, which ship next as a patch.

- **Settings → Databases → Migrate can still say the target was rolled back after a commit that failed.** It deletes the rows it inserted on a fresh connection when the rollback cannot be confirmed, and says "rolled back" also when that delete failed. After a failed Kea migration, look at the target before running it again.
- **A Jen import in merge mode whose plugin commit was not confirmed** shows the error on the page and is recorded in the audit log as `DB_IMPORT`, the row of a completed import. When more plugins follow the one whose commit was lost, the import ends with a general error and the later plugins are not restored.
- **The alert cycle still ends on one answer no real Kea sends:** an `ha-heartbeat` answer whose `arguments` are a list, a string or a number passes the HA check and stops the cycle at the next step, on every pass while it lasts.
- **The support bundle keeps the query values and the fragment of a saved address.** `config.ini.redacted` and the JSON members of the bundle have the user name and password of an address removed and nothing more. If a saved address on your box carries a token in its query or after `#`, treat the bundle as a secret.
- **Nothing looks for a private key in a certificate file until you upload.** A Health check for it is registered. `/etc/jen` and `/etc/jen/ssl` are 0755; the mode is not changed in this release. Two names an interrupted write of an earlier release could leave in that directory are not cleaned by an upload.
- The request body of an oversized certificate upload is still received and spooled to disk before it is refused. The export of every table, the backup download and an import in replace mode ask for no fresh sign-in, where the recovery bundle does. Two CAs that certify each other are refused as a loop. Config history says "No difference from the previous revision." for a revision whose only change is masked. The migration page's Kea half is still three radio groups.

## [7.0.1] - 2026-11-12

*A PATCH to 7.0.0 on the **stable** channel (both channels are offered it). It carries the smaller findings of the two reviews of 7.0.0-beta.15 - Opus's executing pass (AP1 to AP28) and the independent review (five findings) - which were registered when 7.0.0 was promoted with no P1 open. It adds no migration, changes no helper build and no sudoers line, and nothing needs a manual step.*

**What an operator does or notices.**

1. **An ntfy channel: editing its topic asks for the access token again.** The token is kept only for the whole address it is sent to, and the topic is part of that address. A topic is letters, digits, hyphens and underscores, 64 characters at most; a topic that is saved already and has something else in it is still used, as one path segment.
2. **The certificate upload on Settings → Security refuses a certificate no browser would accept**: one that has expired, one that is not valid yet, a CA's own certificate in the server's place, and one issued for a client only. A self-signed certificate is accepted as before.
3. **An SMTP host is a host name or an IP address alone.** `mail.example:25` is refused where it is typed (the port has its own field); an IPv6 address is written without brackets and now works on every edit.
4. **Turning STARTTLS, or its verification, ON for an email channel keeps the stored password.** Turning either off still asks for it.
5. **The single sign-on Redirect URI is checked like the issuer**: an http(s) address with no user name, password, query or fragment in it.

### An address is asked of what dials it

The pass's finding was one sentence: a rule was asked of a second reading of a value. Three of them were addresses.

- **AP1 (P2): a port.** `https://host:+443/` and a port written in Unicode digits passed every address form, because Python reads both as 443, and then failed on every send, because the library that dials refuses them. The address forms now ask that library (`urllib3`) directly.
- **AP7 (P3): a bare `?` or `#` at the end.** An issuer ending in `#` passed, and the discovery path Jen appends then landed in the fragment. A plain address is now asked of its text: it has no `?` and no `#` at all. A webhook's address keeps its query, as before.
- **AP2, AP21 (P2, P3): the ntfy topic.** The token was compared against the server's address while the sender posts to the address plus the topic, and a topic of `../admin` moved the path. There is now one function that builds the target (`alerts.ntfy_target`), from the parts, with the topic as a single encoded path segment; the sender and the comparison both call it, and a typed topic is validated.
- **AP6, AP17 and the independent review's #1 and #3 (P2/P3): the SMTP host.** The check allowed a colon anywhere, so a host with a port was accepted against its own refusal sentence, and an IPv6 host built an address the comparison could not read, so an edit that changed nothing was refused. A value with a colon is now a host only when the whole of it is an IPv6 address.
- **AP8 (P3): `[oidc] redirect_uri`** was stored as typed and printed back. It is validated on the save, named by the startup note and Health when a stored one carries a password, and printed without it.

### A definition's second reader

- **AP3 (P2), a regression of 7.0.0-beta.15's own fix.** When a failed control-socket change is rolled back and the rollback itself raises, the file was never read back. Beta.15 stopped calling such a server "still on the new config", and the certificate step that reads the same list then acted as if the previous config were back: it could reinstall the previous certificate on the host or drop Jen's copy of the new one. The result now carries a second list (`not_known_ids`), and for a server on it the certificate step changes nothing, says STATE NOT KNOWN and records a `remote-unknown` incident.
- **AP11 (P3): the Write mode card's times.** The fix of beta.15 could not change what was printed, because the stored value is ISO text and the time filter prints text unchanged. A new filter (`isofmt`) parses it first, so the three times on the card read `2026-11-12 14:05 UTC` and follow the reader's time-zone pick.

### The certificate upload asks what a verifying client asks

**AP5 (P2, present since 5.9.1).** The upload checked that the certificate and key load together, which an expired certificate also does, and then restarted Jen into an HTTPS no browser accepts. `cert_refusal` now reads the first certificate of the file and refuses it outside its validity window, and - only when the certificate states them - when its extended key usage does not name a server or its key usage allows neither a signature nor a key exchange.

### Masking, by where a secret sits

**AP9 and the independent review's #2 (P3, P2).** In the Config history diff and the masked download, the password inside an address was masked for `http` and `https` only, and a token in a query string was not masked at all. `secret_keys.without_credentials` now drops the user-info of an address of any scheme and masks the value of a query parameter that is named like a secret (`token`, `api_key`, `password` and the rest of the one list). A value with no `://` is not read as an address; that limit is stated in the function.

### The smaller things

- **The independent review's #5.** A save of an email channel that did not carry the "Verify the server's certificate" box at all stored the opt-out. The form now carries a marker beside the box; without it the channel keeps what it has, and a new channel verifies.
- **The independent review's #4.** The note on a channel whose address is withheld spoke of an access token for an email channel; it now speaks of the host.
- **AP18.** A stronger wire is not a new place for a kept SMTP password.
- **AP10, AP20.** A backups folder that cannot be listed made Getting started fail; it is now "the backups folder could not be read" there and "Backups could not be counted" on Settings.
- **AP15.** When the drift record could not be stored, `drift.detected` was emitted again on every pass; the record is now read back from the process until a write lands.
- **AP16.** The certificate alert said "expires in -400 day(s)"; it says "expired 400 day(s) ago", as Health does.
- **AP19.** A viewer or an admin with two Kea servers had one radio group across both Write mode cards.
- **AP4, AP12, AP13.** The write guard's documentation now says that it can write, that a pending change with a silent daemon is refused, and that its restore exception has no caller today.
- **AP24.** The one outbound POST of an alert names its timeout, and the reviewed exception the gate carried for that line is removed.

### Registered, not in this release

AP14 (`ha_failover` is an event with no delivery record: it needs a design, on the 7.1.0 line), the MFA and recovery-bundle rows of AP20, AP22, AP23, the observations AP25 to AP28, and the earlier rows AO7, AO33 and AO37.

### What this release proves and does not

Run before it was filed: the 137 cells of `tests/test_a_second_reading_is_not_the_value.py`, with a real local HTTP server for the ntfy target and certificates minted for the upload check, and every test of the suite that runs without a database. The database-backed suite, the browser journeys, the real Kea versions and the System suite are CI's.

## [7.0.0] - 2026-11-12

*Stable. Everything below shipped beta-first between 2026-11-03 and 2026-11-12.*

**Beta history:** 7.0.0-beta.1, 7.0.0-beta.2, 7.0.0-beta.3, 7.0.0-beta.4, 7.0.0-beta.5, 7.0.0-beta.6, 7.0.0-beta.7, 7.0.0-beta.8, 7.0.0-beta.9, 7.0.0-beta.10, 7.0.0-beta.11, 7.0.0-beta.12, 7.0.0-beta.13, 7.0.0-beta.14, 7.0.0-beta.15. (7.0.0-beta.5 was tagged and never released; 7.0.0-beta.6 is the same product, released.)

There is no Jen 6: the number is 7 because this release changes what Jen needs on a Kea host - a change can now reach a server through the daemon's own API instead of an SSH file replacement - and 6 was skipped on purpose. An operator on 5.70.x upgrades the normal way, `sudo ./install.sh` on the new tarball or the in-app updater. Two core migrations run by themselves on the first start, each guarded statement by statement: 38 (one nullable column on the config history) and 39 (the `login_lockouts` table; no other table is touched). No new setting you have to touch, no sudoers line on Jen's own box, and **no existing server gains a write path or changes how it is written to**. A recovery bundle exported on 5.x restores on 7.0; export a fresh one after upgrading. `docs/upgrading.md` walks through what you may notice, section by section.

### What an operator does or notices on the upgrade

- **Press Update helper (build 22) on every Kea host that has an SSH host.** Build 20 fixes a race in which an investigation logging session could go silently off, build 21 makes two path checks full matches, and build 22 adds the read-only op (`config-loaded`) a Live API server's file proof rests on. A host below build 22 keeps working on File over SSH; a Live API server there accepts a write only over a file Jen itself rendered or the one the change was planned over, and its card says "press Update helper".
- **An email alert channel now verifies its SMTP server's certificate** before it sends the password. A public mail service is unaffected. A server whose certificate is issued by your own CA needs that CA in the Jen host's trust store (or named by `SSL_CERT_FILE`); a server whose certificate cannot be verified, such as a self-signed one, needs **Verify the server's certificate** unticked on its channel. The alert log shows `SSLCertVerificationError` for a channel this stops, and the channel's test button says the same.
- **The daily summary goes only to a channel for All Subnets.** If your only channel with Daily summary ticked is limited to some subnets, add a channel for All Subnets to keep receiving it; the limited channel prints "Not sent to this channel: Daily summary" on its card.
- **An alert sender follows no redirect.** A webhook, Slack, Discord, ntfy, Telegram or Pushover address that answers with a redirect is a failed send whose sentence says so; save the address it redirects to.
- **A channel's secret is write-only** and is asked for again when the place it is sent to changes: a webhook's or ntfy server's address, an SMTP server, port, user name, STARTTLS or verification setting. Single sign-on asks for the client secret again when the issuer or the client ID changes, and such a change takes effect when Jen restarts. A generic webhook's URL, and an ntfy address that was saved with a password in it, are no longer shown on the Alerts page.
- **A subnet-restricted admin** sees and acts on only the alert channels inside their own scope, must select a subnet when saving a channel, and no longer reads Settings → Logs.
- **An admin makes the authentication policy stricter only.** Turning off or loosening the idle session timeout or login rate limiting, leaving the `both` lockout mode, and setting the lockout to 0 are a superadmin's changes.
- **A lockout of 0 minutes now really lasts until *Clear lockouts*.** It used to end by itself within a day. `docs/troubleshooting.md` has the recovery steps.
- **A support bundle made by an earlier release may carry a password.** If a saved address on your box had a user name or password inside it, or a password or token on your box begins with `/` or a drive letter, a bundle downloaded from 5.70.0 or earlier carries it: treat such a file as a secret, and move the user name and password of a saved address to their own fields.
- **HTTPS can be turned on from the Security page again.** Since 5.69.2 a plain-HTTP install had no upload form on Settings → Security → SSL Certificate.

### A configuration is changed over the daemon's own API

Jen used to change a Kea server by replacing its config file over SSH and restarting it, because a live-only API change is lost on Kea's next restart unless something also rewrites the file. `config-write` rewrites the file, and the compatibility rows (`docs/ARCHITECTURE.md` 3.17, run on Kea 3.0.5, 3.2.1 and 3.3.3, identical on all three) proved the daemon keeps what Jen sets across a restart, returns a digest on `config-get`, `config-set` and `config-hash-get`, leaves the old configuration serving when a `config-set` is refused, and writes its file in place. One module, `jen/services/kea_api_config.py`, is the only place those commands are sent. A change is: the investigation marker question; a refusal to change a control socket, a hook library (its `parameters` included) or Jen's TLS paths over the API (those go through the file path); a pending record written before anything is sent; a compare of the daemon's digest with the one the change was built from; `config-set`; `config-write`; and a `config-get` that must carry the digest `config-set` returned, or the content when no digest was answered. Kea has no compare-and-set, so a stranger's change makes the change refuse, and inside the two round trips a second client's `config-set` is overwritten without a trace: one Jen instance per daemon is the supported configuration. A change a restart would lose did not stand: a refused `config-write` is undone over the API, and a `config-write` that never answered is never "ok". What the daemon's own answer cannot prove is reported as needing attention, never undone on a guess. No restart, and no SSH for the change itself.

### Each server has its own write mode, and nothing changes by itself

A server's `config_transport` is `api`, `file` or `off`, shown as Live API, File over SSH and Read-only. A missing key reads as exactly what 5.x did: the file path where the server has an SSH host, nothing where it has none, so an upgraded box writes to exactly the servers it wrote to before. A server added after the upgrade starts on `api` and writes nothing until its operator has allowed it. A value that is not spelled exactly reads as `off` and the Doctor names it, as it names an `api` section with no `api_url` and two sections that point at one Kea endpoint. The Servers page shows each server's write mode in every role, and the badge links to the card.

The per-server card under Settings → Kea is one block named *Write mode*: three radios with the current one marked, the steps the selected mode needs under it with their state (the helper's build, the readiness check, the things you accept), each step with its own button, and a switch button that says what is holding it. The readiness check only reads: the daemon's configuration and digest, a `config-test`, how the endpoint is authenticated and whether it is reached over TLS, and - where SSH is set up - whether the daemon's account may write its file, whether the file carries an include and whether the file and the daemon agree, with the first place they differ named ("at Dhcp4.subnet4[2].pools[0].pool: the file says ..., the daemon ..."; a value under a secret's name is never printed). The switch is the one act of consent: what you accept is given on the switch, for the facts you read, with a recent confirmation of your password, and each named consent is asked only when the facts call for it (the file is rewritten in Kea's own form, so comments and key order go; an endpoint with no authentication; a file edit discarded). Every move between modes is reversible and audited with both modes named. The facts are re-read hourly and before a change when they are a day old; the gate closes with the fact's own sentence only when a fact the consent does not cover appears. The card comes back on the panel a button was pressed in, and on the current mode with its gate open step 3 is green, says *Accepted* and when, and shows the boxes it covers ticked and locked. The gate's own sentences are a superadmin's; an admin or a viewer reads the mode and that a change will stop until a superadmin has read the card. Health has a row, *Live API changes are open*, and the support bundle's `servers.json` says each server's write mode and the stored readiness facts.

On a package install the daemon is an unprivileged account and the file belongs to root. The helper has three ops for that: `config-write-check` (facts only), `allow-config-write` (the daemon's group and mode 0660 on the file, by descriptor, never the directory, never an `o` bit) and `deny-config-write` (0640). A later `apply-config` or restore keeps the group-write bit it finds, and the backup is never group-writable.

### A file on the Kea host is never written over unproved

A `config-write` makes the daemon render its configuration over the file on its host, and a hand edit of that file the daemon never loaded would be lost. Three betas answered "does the file carry anything the daemon has not loaded?" through a table of what Kea writes out by itself, and three reviews each found one more thing the table did not know, so the decision moved to facts the host and the daemon give themselves. A file may be replaced when it is Jen's own rendering (by hash), or the file the change was planned over (the Plan proves it and the change's record carries its hash), or one the daemon has loaded: the file was written before the daemon last committed a configuration, as the Kea host's one clock says, the daemon carries everything the file says, and no change of Jen's is pending. A file that is none of the three stops the change with a sentence that prints both times in UTC and, best effort, the first path where the file and the daemon differ; nothing is sent. The ways out are the ones the sentence names: restart Kea there or reload its configuration, or discard the edit from the card (it is a row in Config history before it can be lost). The same question guards a change, the switch, a settlement and a rollback, and a file-path write onto a Live API server asks about a pending change first. The table of Kea's written-out defaults still names a path in a sentence and decides nothing; three interface keys Kea does not report at their defaults (`dhcp-socket-type`, `outbound-interface`, `service-sockets-retry-wait-time`) and the one rename Kea makes (`hosts-database` to `hosts-databases`) are known by name, measured on the real daemon.

### A change left half-done is settled, never guessed

When a process dies between `config-set` and `config-write`, the daemon runs a change whose file write never happened and a record of it stays on the card. A read never settles it: settlement is made under the change lock, by the Plan of the next change or by **Settle it now** on the card (a superadmin, a recent confirmation, audited), and only over the file the Plan proved. A box beside *Settle it now* keeps the change over a hand edit of the file, with the edit recorded in Config history first; leave it and restart Kea to keep the edit instead. A file that cannot be read is never overwritten. A change whose record could not be written is not sent; one whose record could not be finished is not reported as done; a record that cannot be read as a configuration is a state of its own (damaged) that blocks with a sentence; and an unreadable record store is a refusal, never "nothing pending". The store keeps one pending record per server and service, measures a record's age with the database's own clock (Jen and its database may run on different hosts), and reads a negative age as old. The retention prune never removes the record that is the only account of what a daemon may be running, nor the newest record of the file Kea last wrote.

### Change sets, rollback, restore and import

A change set takes every target over its own mode: file targets are written first (not yet live), Live API targets second (live at once), the restart ranges over the file targets only, and a target changed over the API is put back over the API; the result lines say which. One change runs at a time on a box (a second waits up to 120 seconds and says so). A rollback over the API proves its file both ways before `config-set` goes out and is refused before anything is sent when the file cannot be proved: the daemon and its file then both keep the change, which is one state and not two, and Config history is the way back. A failed rollback whose outcome nobody established is said to be not known, with where to look. A restore from Config history and the Windows or ISC import go through the same module on a Live API server, send the live digest read in that same request, and restart nothing; a restore asks for a pending settlement first. Every preview validates on the server's own write mode and says so when nothing could be validated. Config history labels its rows (`rollback`, `switch`, `pending`, a rendering of Kea's own), heads its last column *Hash* and says *file* or *Kea digest* on each row, and masks a password inside a URL value as it masks one under a secret's name. Author Kea Config writes Jen's whole file, which the API does not carry, so a Live API server is named as not a target and the POST refuses it.

Control-socket changes and investigation logging stay on the file path: a change to `control-sockets` is never sent over the socket it changes, and the host restores the logging marker from the file. dhcp6 and D2 stay on the file path too.

### Investigation logging and the host's deadline

The host's timer keeps verifying after a restore - until Jen forgets the session or its deadline plus 15 minutes - because an API write built before a restore can land over it. The rule the helper's build 20 enforces: a marker is not a session; the host's re-verify acts on the marker of its own session, the one whose deadline its record carries, and a marker with another deadline is a new session. Jen keeps out of the window in which the host restores logging (within two minutes of a deadline, and while an overdue entry is unresolved), and asks about that window at Plan, before anything is written anywhere. The investigation model test gained the API write as an operation, the host's restore landing between `config-hash-get` and `config-set` as a fault, an unreadable store as a fault, and two invariants (I12: a session Jen armed keeps its marker until its own deadline; I13: an unreadable store is never "none").

### A secret goes only where it was typed for

Settings → Alerts carried every channel's decrypted configuration into the page for every admin. The page now carries an allowlist of keys per channel type, no write-only key among them; the edit form says *Saved - leave blank to keep*; and a blank on an edit keeps the stored value only while the channel delivers to the same place. "The same place" is the whole destination as its sender dials it: a webhook's address with its path as written, an ntfy server, an SMTP server with its port, user name, STARTTLS and verification, and for single sign-on the issuer with its path (the realm or tenant) and the client ID. A blank for a new place is refused with the field named, never carried and never silently emptied; a blank optional secret with nothing stored is none. Every alert sender posts through one function that follows no redirect, and STARTTLS verifies the certificate and the name before `login`. Every address a form takes is asked one question - an `http://` or `https://` address with a host, a port that is a number from 1 to 65535, no user name or password, nothing a client would read differently - the single sign-on issuer and its disabled save included; the SMTP host is a host name or an IP address alone. A stored address that fails the question is withheld from the page and still used as saved, and the startup warning and Health's credential row name it.

The support bundle masks a value by the name of its key alone, whatever the value looks like and whatever its container; every member of the archive, the READMEs included, is written through one pass that removes the user name and password of every address; and the bundle is downloaded by the page's button, a POST behind the form's token.

### Access, lockouts and bounds

A subnet-restricted admin's alert channel covers only subnets they can see, and the list, save, delete and test routes act only on a channel whose scope lies inside the caller's own; anything else answers "Channel not found.". A stored subnet scope that is damaged - on an account, a channel or an OIDC group map - is no subnets, never every subnet. An OIDC login that changes an account's role or subnets ends that account's other sessions. A failed single sign-on callback names no account and is counted against the address it came from, so failed callbacks from anyone can no longer refuse single sign-on for everyone.

A permanent lockout is a row, written the moment an address or an account crosses the threshold under a lockout of 0, read before any attempt is counted, and deleted by *Clear lockouts* and by nothing else. The Login Rate Limiting card prints how many are in force, and clearing says how many attempts it cleared and how many permanent lockouts it ended. The minutes a locked-out user is told, for the password and for the second factor, are the expiry of the Nth most recent attempt, N the threshold, measured in the bucket that locked. A lockout check that cannot be made refuses the login for a minute.

Every bounded settings number has one table (`jen/services/setting_bounds.py`) and one reader, so the way in and the way out cannot disagree: a stored value past its bound is applied at the bound, a retention of 0 on a history table keeps one day (only the audit log may say 0 for "forever"), and the Security, System, Alerts and Reports pages print what the server applies. A policy of several rows is saved in one transaction and says "saved" only when every row is committed. One whole-number test decides for every form value and path segment, and a digit that is not an ASCII digit is refused.

### What this release proves and does not

The compatibility suite drives Jen's own transport against real kea-dhcp4 3.0.5, 3.2.1 and 3.3.3, the System boundaries suite runs a Live API server and a File over SSH server against real daemons, a real helper and a real sshd, and the upgrade-from-stable CI legs run 5.70.0 to this line and assert the upgrade wrote no `config_transport`. The alert senders are tested against real local HTTP servers and a real SMTP server with STARTTLS and a throwaway CA. Each beta had an executing pass before its archive went to review, and the line had independent reviews from 7.0.0-beta.11 on. Not shown: a systemd package host (the helper's grant is tested with the daemon's account stubbed, and `docs/ARCHITECTURE.md` 3.17 says so), the Control Agent path (the rows drive the daemon's own socket), and dhcp6 and D2 over the API.

### Known at release, registered for 7.0.1

The reviews of 7.0.0-beta.15 found no blocking defect and these, which ship next as a patch. When a change to an https control socket on a File over SSH server fails and the revert itself raises, Jen may put the previous certificate back on the Kea host, or drop its own copy of the new one, without knowing which socket entry the config holds; restore the last good config from Config history and set the socket up again. A port written with a sign or with digits that are not ASCII is accepted by an address form and then fails every send. An ntfy access token is kept across a change of topic, and a topic is not held to the rule its server address is. An email channel on an IPv6 SMTP host asks for its password on every edit. A password in a URL's query string, or in an address that is not `http` or `https`, is not masked in a Kea config a person reads. The certificate upload accepts an expired certificate. A channel can be created with an empty address or without a secret it needs; it fails closed and nothing is sent. The bundled dns-sync and presence plugins follow redirects with their own HTTP client and are fixed in their own repositories.

## [5.70.0] - 2026-11-03

*Stable. Everything below shipped beta-first between 2026-11-01 and 2026-11-02.*

**Beta history:** 5.70.0-beta.1, 5.70.0-beta.2, 5.70.0-beta.3, 5.70.0-beta.4, 5.70.0-beta.5.

An operator on 5.69.x upgrades the normal way, `sudo ./install.sh` on the new tarball or the in-app updater, and nothing is yours to do. One core migration (37, a nullable `badge_color` column on `subnet_notes`) runs by itself on the first start, guarded statement by statement so an interrupted upgrade finishes on the next start. Nothing in this release changes how Jen talks to Kea, touches a Kea host or changes the configuration. One new address, `POST /session/touch`, which moves a session's last-active time and nothing else, and one new static file, `static/css/print.css`. A box that installed beta.4 keeps a 28-byte placeholder at `var/branding/logo.png` that nothing reads. `docs/upgrading.md` walks through what you may notice, section by section.

### The lists sort and page where you are, and say what is on them

A click on a column heading or a page number on Leases, Devices and Reservations used to reload the whole page and put you back at the top. The table now changes in place, the address bar changes with it (Back returns to the previous sort), and the page keeps its place; a page number also brings the top of the new page into view. Each link still carries its real address, so a click with Ctrl, Cmd or Shift, or the middle button, opens the sorted view in a new tab, and the page works with scripts off. The heading the list is sorted by is announced to a screen reader as ascending or descending, and a hand-typed or stale `?sort=` marks the column the rows are really in; Devices accepts only the sort keys it has a heading for, and the page links carry the minutes filter encoded.

The summary line lives inside the part of the page that changes. "212 active leases in IoT" is the first line of the results on Leases, Devices and Reservations (and their IPv6 views) and follows every filter. On Leases it also says how many of the listed leases expire within the hour and how many carry a reservation; each clause is left out when it is zero. A reservation counts only when it is in a subnet the signed-in account may see, so an account limited to some subnets never reads a number that a hidden subnet contributed to. The history view says "the history, expired ones included". Counts agree with their noun ("1 lease", "145 leases", "0 leases"), and a host with no name shows "no hostname" in muted text; sorting by hostname puts the unnamed together.

A list that is empty because of a filter says so, and names it: "No active leases match “printer” in IoT". One button, **Clear filters**, drops every filter and keeps the rows per page, the sort order and the history view. With no filter in force the sentence and its buttons are what they always were.

Rows per page is remembered in the browser. Pick 100 on Leases once and Leases opens at 100 on that browser until you pick another; Devices and Reservations keep their own. It is one small cookie, `jen_view`, that holds nothing but those choices (Show all, 50, 100 or 250; anything else in it is ignored and rewritten). It is not a secret and changes how many of your own rows a page shows, never which rows. The history and stale-only views are not remembered, and **Clear** keeps the choice.

A MAC or an IP is copied with a click, on Leases, Devices, Reservations, the dashboard's recent leases, the action menus and Search: the notice says "Copied" with the value. Jen is served over plain http on many home LANs, where the browser refuses its clipboard interface; there Jen selects the text and uses the older copy command, so the click works in both places. On a phone, tapping an IP copies it and tapping the rest of the row opens the row's actions. The IP on a Leases row no longer links to a search for itself. On the Search page the text you searched for is highlighted in the hostname, IP and MAC cells; a client names itself, so the text is escaped before it is marked, and clicking a highlighted value still copies the whole, unmarked value.

The browser's own pop-up boxes are retired. Jen asked the browser for one in eighteen places; a short answer is now a small notice in the bottom-right corner of the window (above the tab bar on a phone). A success or an info notice leaves by itself after five seconds and waits while the pointer is on it; an error or a warning stays until you close it, and a screen reader hears those at once. A question that needs a typed answer is Jen's own dialog: focus goes to the field, Enter confirms, Escape cancels, an empty name cancels, Tab stays inside it and focus goes back to the button you pressed. Saving a filter on Leases or Reservations no longer reloads the page; the new name is already in the list, selected. The messages at the top of a page have a close button, a success or info message fades after six seconds, and with the system's reduced-motion setting on nothing slides or fades gradually.

### Subnets: a badge color per subnet, usage on the card, options in view

A subnet's badge color is chosen per subnet, from seven: blue, green, red, orange, yellow, purple or mono. It used to come from the subnet's name, so three names the maintainer's own network happened to use were blue or green and any further name got no color at all. It is now stored against the subnet's number in the same row that holds the subnet's note (migration 37). On the Subnets page an administrator clicks the name on a card, a row of seven swatches opens, each showing the subnet's own name in that color, and the pick is saved at once. A subnet with no pick is blue. Blue and green are, byte for byte, the declarations the old rules carried; yellow and purple are mixed toward the text color so they stay readable on all seven themes (a test measures every theme). A viewer sees the badge and no picker, and a subnet an account may not see has no badge, no color and no link. An administrator's first visit shows a dismissible line saying the badge is the picker; dismissing it is remembered by that browser.

The badge is also a filter. On Leases, Devices and Reservations it links to the same page with `?subnet=` set, keeping the search, sort and status you had and starting at page one; from the dashboard's recent leases and from Search it goes to the lease list for the subnet. An account that may see only some subnets gets a link only for its own.

A subnet card shows its usage the way the dashboard counts it: active leases, and the pool as used of size with a percentage and a small meter that turns amber at the alert threshold and red when the pool is full. A lease counts when it is active and a pool's size is the addresses its ranges hold, so the card and the dashboard agree. When Kea could not be read the card says "unavailable", and a subnet with no pool says "no pool". A collapsed "Options" line on each card ("3 here · 2 inherited") opens to the options in effect for the subnet, read by the same reader as the Options page; administrators see it, a viewer does not. Durations on the subnet pages read as people say them ("1 h", "90 min", "2 h 30 min", "1 d 12 h").

Delete subnet moved behind Edit: the red button that sat on every card is now the last section of the edit page, with the same confirmation, the same route and the same refusals (a subnet that still has leases or reservations is not deleted). Delete stale leases moved to the foot of the Leases table as a quiet secondary button, with the same confirmation and route; a viewer has none. A lease with a reservation never could be released from that list and now shows a disabled box that says why, and "Select all" and the "N selected" count cover only the boxes that can be ticked.

### An idle session says so, on the server's clock

Jen signs a session out after a period of inactivity, and until now the first you heard of it was a dead form. Every page now knows when its session ends, and two minutes before it a dialog reads "You will be signed out in 1:59 for inactivity" with **Stay signed in** and **Sign out now**. Escape answers Stay signed in, Tab stays inside the dialog and focus returns to where it was. A second tab, or any request that keeps the session alive, closes the dialog by itself. If nobody answers, the page goes to the sign-in page and, after you sign in, comes back to the page you were on; a page the server sends away because the session had already ended does the same. If the renewal itself fails (an expired form token, a proxy error) the dialog stays open and says so. **Stay signed in** is `POST /session/touch`: it needs a signed-in session and the usual form token, a GET is refused, and an anonymous or cross-site request never reaches it. It follows a redirect by where it went: the sign-in page means the session ended, the forced password change or a proxy's own redirect does not. The session's deadline is computed in one place, so the number the page shows is the number the server enforces.

Every timer is set on the server's clock, measured against the browser's steady clock (`performance.now()`), so a computer whose clock is wrong neither warns early nor signs anyone out early, and a person correcting their computer's time while a page is open moves nothing. Each deadline travels with the server's own time and the session state it was computed from, so a late reply never overrides a newer one and a deadline without the clock is ignored; a deadline more than a year ahead is ignored. The value one tab shares with the others is kept under a key that belongs to one sign-in, so a different account signing in within the same browser profile never reads the old one.

A timeout that is cut or switched off reaches a page that is already open: a deadline that arrives in a response is taken in both directions, and "off" is a word (`X-Jen-Session-Expires: off`), never an absence, so an administrator who switches the timeout off does not leave open pages walking a live session to the sign-in form at its old deadline. A hand-edited timeout setting that is not a whole number of minutes reads as 60 (with one warning in the log) instead of failing every request, and the four places that save the setting accept exactly what is applied.

A page that refreshes itself does not keep you signed in. Health Center (every minute), HA maintenance (every five seconds), a Trace watch and the Servers page (which reloads itself every thirty seconds) used to count every poll as activity, so an open tab held a session open for ever and the sign-out the dialog announces never came. A request marked `X-Jen-Poll: 1` never moves the session's last-active time (the Servers reload, which is a navigation and cannot carry a header, marks its address `?_poll=1` for the moment of the reload); the marker can only stop an extension, never cause one. The dashboard's own refresh was already outside the rule. The forced password change screen is signed in too: it carries the same dialog and the touch works for it.

### Forms and printing

A mistake in a form is printed under its field. A mistake that belongs to one input (a color that is not a color, a port, a path, a username, a password confirmation, a subnet's pool) is printed in red directly under that input, the input is marked invalid for assistive technology and tied to its message, the first one takes focus, and typing in the field clears it. About sixty refusals across Settings, Users, API keys, Subnets, Reservations, DDNS and Databases are converted. A refusal about the whole form or about a Kea host (the identity guard's refusals among them) is still a notice at the top, and so is a mistake whose field is not showing, or on a page that has no such input (the sign-in page included), so nothing is ever lost. An error carries the page its form was on and lands under an input only there (fifteen field names exist on two pages). The list of pending errors is held to 2,000 bytes whatever its count, because it travels in the 4,093-byte session cookie; what does not fit becomes an ordinary notice. Every hint under a field, two beside a select box and two notes beside a form included, is tied to its control, so a screen reader reads it with the field.

A half-edited long form asks before it is left. On Settings → Kea (each save form), Alerts, Access & Security, the custom palette under Appearance, Databases, DDNS naming, a DHCP class, Add and Edit subnet, Add reservation and the Kea config author, the browser asks "Leave site?" when you navigate away with changes you have not saved. Saving never asks, nor does an unchanged form, nor does changing a value and changing it back, nor the session dialog's own sign-out or the sign-in redirect; the three list filters, which swap on change, are not guarded. A form swapped inside a guarded form that nobody has typed in takes its snapshot again.

Two guards against losing work. Under Settings → Kea, an endpoint reached over http while the Kea API is https, and that takes the Kea API's password, says so where "Inherit the Kea API password" is chosen, and the save's confirmation repeats it: the inherited password then travels to it in clear text. The Author Kea Config page keeps the form you typed in this browser tab as a draft (nothing is stored on the server), so a password confirmation that aged out in the middle of an apply no longer costs you the form; the page says when it restored one and offers "Discard draft". The draft is dropped when the config is written.

Every password field has a Show password button, on every page (sign-in, profile, users, Settings, the setup wizard): it shows what you typed and hides it again, can be reached with the keyboard, says what it will do, and changes nothing about the field's autocomplete.

A page prints without its chrome. Printing a page, portrait or landscape, leaves out the menu, the section tabs, the filters, the buttons, the page numbers and the notices, includes the columns a phone would hide (the phone layout is a screen layout only), opens every details section for the printout and closes it again, prints no web address after a link, and puts one line at the top saying where and when the page was printed. A portrait printout is about 700 pixels wide, which used to match the Settings pages' phone layout and lose seventeen card bodies; the print rules are now one file, `static/css/print.css`, which every page links, the sign-in and error pages included, and every width-based rule in the product names the screen. A collapsed card prints whole.

### Spelling, counts and times

Jen is written in American English. 959 British spellings sat in the pages, the messages, the code's comments, the tests and the documentation (color and behavior with a u, recognize and initialize with an s, labeled and canceled with two l's, gray with an e, license with a c, and some seventy more forms); every one is now the American form, across 220 files, and `tests/test_american_spelling.py` walks the whole tree on every push with a table of words and fails on the first British form it finds. The table is a list of words, never a suffix rule, so "advertise", "promise" and "exercise" are safe. Twelve spellings stay by design because they are contracts rather than sentences (a stored settings key, a library's own exception name, an API field's name as it shipped, the Wake & Actions plugin's route and sentence, and the Kea helper's reply field that Jen reads); each is listed in the test with its reason. The bundled plugins and `jen-kea-helper` are excluded from the pass: a plugin's spelling is fixed in its own release, and a change to the helper is a helper build.

Counts have thousands separators: "12,000 active leases" on the dashboard cards and totals, the Subnets cards, Reports, the IP map, Search, Health and the import and repair pages, and the dashboard's own refresh writes its numbers the same way. The grouping is the American one whatever the browser's language. Durations, percentages, ports, identifiers and years are not counts and are untouched.

Every time on a page is a time you can read in your own zone. The four time formats the pages use print a `<time>` element whose text is the UTC wording they always printed; a small script shows it in the browser's own zone by default (`2037-06-16 00:00 GMT+12`, with the UTC reading in the tooltip), and the **Times** choice beside the theme (in the desktop palette menu and in the phone sheet) switches the whole page to UTC and back. Like the theme it belongs to the browser, not the account. It also runs on every list that refreshes in place, and a page with scripts off keeps the UTC text. On a touch screen, tapping a time says "UTC: 2026-11-02 14:05 UTC" in a notice; a desktop keeps the tooltip and a click does nothing.

## [5.69.4] - 2026-10-31

Stable. A PATCH to 5.69.3: no new feature and no migration, shipped straight to the stable channel after the pre-release pass (Opus's executing pass on the 5.69.3 tag, ChatGPT's review of it, and the author's own second pass, one Q). `docs/upgrading.md` gains a 5.69.4 section at its head; the page is not restarted (that happens on the first release after a promotion).

**An account limited to some subnets could read every subnet's name, CIDR and counts - on Servers, in Health and through the metrics settings.** The rule that a subnet's data belongs to the accounts that may see the subnet (RBAC-001) had a sibling nobody had written down: the subnets *themselves* are scoped, and 5.68.0 applied it to the About page and to nothing else. Four readers had not asked. The **Compare Leases** card on Servers listed one row per subnet any server reported, named from the unfiltered subnet map, to any signed-in account - a viewer limited to one subnet read every subnet's name and each server's assigned count, and a hidden subnet's disagreement between two servers could flag a row the viewer could see. Three **Health** checks put a subnet's name, CIDR, id or a Doctor finding about the whole config into the text of `/health-center/data`, which any viewer may read: the subnet map against Kea's live config, "every Kea subnet is named", and the Configuration Doctor. The **drift check** button on Settings -> Kea answered the whole issue list to a limited admin. And a limited admin could read the live **metrics token** off Settings -> Alerts and could switch `metrics_open` on, after which `/metrics` - which has no user and is authorized by that token or that flag - printed every subnet's name, CIDR and counts to whoever asked. Now the Compare Leases rows are the caller's (a row for a subnet the caller may not see is dropped, never renamed, never counted into a visible row), the three Health checks read "fleet-wide summary is for unrestricted accounts" for such an account exactly as four others already did, the drift check and the metrics settings need an account that may see every subnet (the Doctor's rule), and the metrics card shows a limited admin a sentence instead of the token and the form; `/metrics` itself is unchanged, because a scrape endpoint authorized by a token is exactly as private as the people who may hold the token. The matrix test that should have caught this passed with the Compare Leases branch never executed (the card renders only when a second server reports HA status and statistics, and the fixture seeded neither); the fixture now seeds both and the rows assert the unrestricted body DOES name the subnet, so a restricted body that does not is a fact about the filter. A new whole-tree sweep (S16) reads every use of the subnet map in `jen/` and `plugins/` - 140 of them - and asks each to scope or be named with its reason; it found two more readers the register had not (the OIDC group-mapping preview on Settings -> Security printed every subnet's name into the page for any admin, and the DDNS D2 tab derived its reverse-zone hints from every subnet's CIDR), both now scoped. The author's own second pass then ran the readers as every principal and found three more of the same class in the Health data: the Kea 3.2 readiness row "No removed config keys" prints each finding's path - `subnet4[id 2]`, a shared network's and a class's name - over the whole config, and three callers ran Health without telling it who was asking (the dashboard's readiness widget, the readiness API, and Getting started, which printed "Kea subnet id(s) 42 have no name in Jen" to a limited admin). The row skips for a limited account like its siblings and every caller passes the flag; a test refuses a call that does not.

**Health never shows what a check's `except` caught.** A check that raised became a failed row whose text was the exception's own - a database driver's message carries the host and port, a `requests` message the path - and `/health-center/data` is a viewer's. Both runners now write the exception to the Jen log and put one fixed sentence on the row. **One definition of a secret key.** The Kea-config masker (the config-history diff and download a non-superadmin reads, and the authoring preview) and the support bundle each had their own list of key names, and they disagreed in both directions: `token`, `api-key`, `client_secret` and `passwd` passed in clear into the diff, and a `-secret` into the bundle. Both ask `jen/services/secret_keys.py::is_secret_key` now (hyphen and underscore read alike; a key that names a *path* to a secret is never one), and a test refuses a second list.

**One definition of a config's Jen-TLS paths.** Author Kea Config told the helper that the trust anchor was a directory while the https setup and the restore said it was a file, so an authored https config whose trust anchor was Jen's CA file was refused with "TLS file not found" while a restore of the same text passed. All three ask `referenced_tls_paths` (Jen's three files, each a file, only when the config names them); a path that is not Jen's is not Jen's to check. The helper is unchanged.

**A certificate's name is judged as a TLS verifier judges it, and an IPv4-mapped IPv6 address is refused where a certificate would be issued for it.** Jen compared a certificate's name with the address it dials through the credential rule's "same place" function, whose fold (`::ffff:10.0.0.9` and `10.0.0.9` are one place for a *password*, deliberately) is not the rule any TLS client uses: openssl and urllib3 refuse a certificate for one spelling when the other is dialed, in both directions. And Jen could produce such a record from a configuration every saver accepted. The comparison now has no fold (addresses equal as addresses, DNS names equal as lower-case A-labels, `kea-a.` is not `kea-a`); the SSH host and Kea API address savers and the https setup's bind address refuse the mapped spelling with a sentence that says to use the IPv4 address; a record saved before this release with one reads as refused at the setup and at Rotate Kea CA and is never silently re-issued. A certificate's DNS names are the ones the verifier's own parser accepts (a tab, a NUL, a wildcard, a label over 63 characters is no name), where 5.69.3 filtered by character.

**The last two superadmin routes that reach the Kea host ask for a recent password.** Installing the Kea package (`apt` with sudo on every SSH host) and switching IPv6 on or off (the daemons started or stopped over SSH) were superadmin-only with no confirmation and were pinned and reported in 5.69.3. The install button runs without leaving the page, so a stale confirmation there is a 401 answer with the confirmation page's address, which the page now follows (one place, `jenFetch`, for every fetch route that later needs it); the IPv6 switch is the ordinary redirect. After confirming, the person clicks again - a request is never replayed. **An import tells you when its note was not kept**, the sentence a restore already used.

**A save of an unrelated field can no longer walk a mapped address past the wall.** The "this value is unchanged, do not re-validate it" tests of the SSH host and of the Kea address fold the mapped spelling onto the saved IPv4 (the credential rule's fold), so re-submitting `10.0.0.9` as `::ffff:10.0.0.9` was "unchanged" and skipped the new refusal; a mapped spelling is unchanged only as the identical text. The DNS provider's API address, which shares the Kea address validator, may carry a reverse proxy's base path again (the Kea shape rule is for a Kea address), and a Kea address refused for its path now says why. A DNS name in a certificate that reads as an IP literal is no name. The secret-key definition also covers `passphrase`, `pwd`, `apikey`, `secret_key`, `private_key`, `authorization`, `credentials` and camelCase spellings.

**The small ones.** The route-gate test now follows every chain of functions to the five writes of a Kea config, a restart or the SSH key (it found the 14 routes Opus found, and the open population is exactly the two admin routes with their reasons); `record_attention` refuses to store a note the strict reader would refuse (a server id of `None` or an empty string used to write one, and every later read raised); a leading `//` in a config's TLS path is the same file as `/`; a Kea API address carries one shape - `scheme://host:port`, no user-info, path, query or fragment - asked by every saver and the probe (an address saved earlier with a path is refused at its next save, never rewritten); and the Probe button answers "IPv6 is off" for a kea-dhcp6 probe while the IPv6 switch is off, before anything is dialed.

## [5.69.3] - 2026-10-30

Stable. A PATCH to 5.69.2: no new feature and no migration, shipped straight to the stable channel after the two-agent pre-release pass (Opus's executing pass on the 5.69.2 tag, ChatGPT's review of it, and the author's own second pass, one Q). `docs/upgrading.md` gains a 5.69.3 section at its head; the page is not restarted (that happens on the first release after a promotion).

**An admin's probe can no longer make Jen send the Kea API credential over http to the Kea host.** Since 5.69.0 (Q179) the probe on Settings -> Kea has let an admin test a candidate address, on the grounds that it is limited to the host Jen already reaches. The check compared the HOST only. With the endpoint configured `https://kea-a:8004`, an admin - who cannot read the saved Kea API password - could post `http://kea-a:<any port>` as the candidate and Jen sent the saved credential in an `Authorization: Basic` header over clear text to that port. The destination is still the Kea host Jen already reaches (the disclosure needs a second vantage: a listener on that host, or a place on the wire between Jen and it), which is why this is a P2 and not a P1, but the rule it implements - CRED-002's "the same place a secret is sent to" - is scheme, host and port, and the docstring's promise that the scheme is never downgraded was true only of the `:8004` fallback. The definition is now one function, `auth.no_weaker_scheme`: the candidate is https, or the configured address is http already. An admin's candidate must be the same host AND over no weaker scheme; a superadmin may still type any address, an http test of an https endpoint included, deliberately. The refusal names both halves.

**Every writer of the Kea host's config, and the settings that decide who signs in, ask for the same confirmation.** Restoring a revision from Config history is a superadmin's, as it was, but its sibling - the unmasked download of the same revision - asked for a password confirmed in the last ten minutes and the restore did not; now it does, and so do applying an import, authoring a Kea config, installing the Kea host helper and saving the single-sign-on settings (who may sign in and with what role, `default_role` accepting `superadmin`). Replacing Jen's only SSH key is a superadmin's now (an admin sees a sentence where the button was; the old key is kept as `.prev`). A new `ast` test walks every route that writes the config file, restarts a Kea daemon or Jen, replaces the key or writes `[oidc]`, and asks for the decorators; two superadmin routes that reach the Kea host carry no step-up (installing the Kea package, a fetch route whose page could not follow a redirect, and the IPv6 switch) and are pinned and reported rather than claimed. A restore whose restart fails used to be a flash that was gone with the page: the daemon may be stopped on a config it was just given. It is now a durable note on Servers and in Health (`config-restart-failed`, shared with an import whose restart fails), ended by the next restart of that daemon that works, and the restore passes the certificate paths its config names to the preflight, as every other writer of a control socket does.

**A second record of a daemon counts whoever issued its pair.** The rule that one daemon is one rotation target counted a second record only when Jen's own CA had issued its pair; a pair an administrator's CA issued held files at the same fixed remote paths, the rotation installed over them and the setup would have allowed the second record. Every record that holds files at all now counts. **An empty name is no name.** A certificate whose only name is an empty DNS name, a name of only spaces, dots and stars, or an IP network (a range, not an address) read as naming a blank machine and was refused with the sentence whose remedy is wrong for it; it now reads as naming nothing, with the right one. **Validation reaches as far as the writer.** The additional-servers form is checked at the length the writer requires before anything is validated, so a form with a list short is refused with the inconsistency sentence and nothing reaches the config.

**The destination guard sees the TLS settings.** Whom Jen trusts (`api_ca`, `api_tls_verify`) and which client identity it presents decide who may receive what Jen sends. Every writer of them was already a superadmin's with a step-up by convention; the config writer's guard now asks the question itself, so a new writer cannot forget it. No route or rotation write meets the guard outside a step-up.

**The small ones.** The Acknowledge button on Servers is rendered only for an incident with a category; the CHANGELOG sentence of 5.69.2 has its full stop; the test of the fixed `openssl` lookup executes both lookups; the docstring of the group certificate reader says that the group verdict moves on five of its twenty shapes and no recorded outcome does; troubleshooting says where Jen looks for `openssl` and that Health prints no line when it finds none; and, from ISC's 3.0.5 release notes, that investigation logging can crash a busy daemon on Kea 3.0.4 or earlier (the logging level it turns on is the one whose debug output of dropped packets could crash the daemon), so the Kea host should be upgraded first - on the page, and in the help text of the switch.

## [5.69.2] - 2026-10-28

Stable. A PATCH to 5.69.1: no new feature and no migration, shipped straight to the stable channel after the two-agent pre-release pass (the reviewer's review of 5.69.1 and the pass's own register, one Q). `docs/upgrading.md` gains a 5.69.2 section at its head; the page is not restarted (that happens on the first release after a promotion).

**A rotation's note belongs to the CA it was written under.** 5.69.1 wrote a `rotation-pending` note for every record a rotation does not rotate and finished it from Jen's files after the commit. It handled ONE rotation: a second rotation, run while the first one's final write had been refused, refreshed the earlier note at the upsert (the dedupe key is the server, the service and the category - exactly where the generation was lost) and its failure path then cleared it, so the incident that said a parked daemon still ran a replaced CA was gone, with only the files left to say it. `record_attention` now refuses to refresh a `rotation-pending` note under a different CA fingerprint, and Rotate reconciles an earlier generation's note before it starts and refuses - changing nothing, naming the records and the reason - when the incident store cannot take the note that finishes it. Its failure path clears only the notes it wrote. The note has no Acknowledge button and the acknowledge route refuses the category: it is Jen's own bookkeeping, and acknowledging it dropped the obligation.

**The incident store is read strict where a rotation decides from it.** The dependency set (which records the rotation owes a note for) and the reconcile read the store through the strict reader, so a database that cannot be read refuses the rotation instead of reading as "the operator forgot nothing"; Forget stale records says it could not read the notes and carries on. The fail-closed sweep that audits `except` clauses on security and safety paths now covers `kea_changeset.py` and `kea_tls.py` (thirty-odd sites, each argued).

**A certificate that names nothing proves nothing.** A Jen-signed certificate with no DNS or IP name (no subject alternative name, one holding only an e-mail or URI name, one that does not parse) used to read as "names no destination, so not judged" and became a rotation target. It is now refused wherever a role is judged: the rotation's inventory in both branches, the recovery, the setup's check of its own existing record, and the put-back. Jen's own issuer always writes the bind address, so the record was hand-placed, restored from elsewhere or damaged; the sentence says to remove the direct socket and set it up again, or restore the certificate Jen issued.

**The address Jen dials is judged as a TLS client judges it.** 5.69.1 required it to be the certificate's FIRST name, which refused a record whose address had been changed to the machine's DNS name - the certificate's second name, one every client accepts - and one refused record blocked the whole fleet's rotation. The URL half now passes when any name the certificate carries matches; the SSH host Jen logs into is still the last name, which is the half the review's finding needed. A record dialed at a name or at the machine's other address is rotated with the certificate's own bind address (re-issuing for the URL's host would have dropped it), and `issue_server_cert` itself refuses a bind that is not an IP literal (the daemon binds an address): the guard lived only in the setup's form.

**One daemon is one target, parked records included.** The setup already refused to run while another record shared its daemon, even one not dialed over https now; the rotation kept an exemption for that record, so a target's install overwrote the certificate a parked record's files described, the rotation reported success, and Health then said the parked daemon still ran a replaced CA. The rotation now asks the setup's own question - one function, one signature - of every target over the records that are not targets, and a record whose files name another machine or no machine still counts (the absence of evidence is never evidence); the remedy sentences in Rotate and Health name the one action the setup accepts (remove one of the two records or re-point it) instead of "set it up again", which the setup would refuse.

**A saved SSH host is exempt on its own record only.** The exemption that lets a form re-submit a scoped IPv6 SSH host saved before 5.69.1 was a set over every record, so the host could be copied onto another one, and too strict across spellings (the same address in brackets or upper case was refused). It is now the value saved for THAT record, found by the row's id (a row posted with a blank id that is exactly a saved server keeps that server's exemption, under the conditions the save itself uses to adopt it), compared by its literal form - brackets, case and the expanded spelling of the address are one host, a different scope is a different host - and never by the URL parser the comparison first used, which read the host out of `-oProxyCommand=x@[fe80::1%eth0]` and saved it. `save_infra_ssh` holds the identity lock like the other writers of an SSH host.

**Every restart of Jen is behind one gate.** Saving the ports and threads, uploading Jen's own SSL certificate and removing it each ended in a restart of Jen and needed only an admin; `restart_jen` needs a superadmin whose password was confirmed in the last ten minutes. All four now do. The forms for them are shown to a superadmin only, and a test walks every caller of `runtime.restart_service()` in the tree and asks for both decorators.

**The small ones.** A stale-marked record is judged on its previous certificate on the ordinary path and in a recovery, as the group functions already did (the two answered opposite things); the spelling table's matcher half uses urllib3's matcher, which runs on every Python and answers for the scoped rows; `names_match("", "")` is false; the rotation's refusal tells a note that could not be written from one that was stored and cannot be read back, and so does the audit row of a refused forget; `_has_incident` compares server ids as text; a removal that changed nothing no longer flashes an empty list; `openssl` is looked up on a fixed list rather than the service's PATH; the docstrings of `_group_certificate`, `_forgotten_labels` and `issue_server_cert` say what they do. Two earlier pins are inverted by this release's own items and named in their tests: a record that is not dialed over https now was no second owner of a daemon for the rotation, and a certificate with no name was "not judged".

## [5.69.1] - 2026-10-28

Stable. A PATCH to 5.69.0: no new feature and no migration, shipped straight to the stable channel after the two-agent pre-release pass (the reviewer's review of 5.69.0-beta.31 and that pass's register, one Q). It is also the first release commit after the 5.69.0 promotion, so it starts a fresh `docs/upgrading.md` ("Upgrading from 5.69.0"; the 5.68.0 to 5.69.0 page is archived beside the older ones) and moves the upgrade-from-stable CI job to start from 5.69.0.

**A certificate's names carry their roles in their order.** The certificate Jen issues for a daemon lists the address it serves first and the machine it was installed on last (one name is both), and DER keeps the order. The check that decides whether a saved record is the daemon of the server record it sits under grouped the names by type and compared any configured name with any certificate name, so an SSH host changed to the daemon's address, or the two names swapped, was accepted. Each role is now compared with its own configured name: the address Jen dials with the first, the SSH host Jen logs into with the last, in the rotation's check, in the recovery and in the second wall that stops a saved pair being put back on a different machine. The sentence says which name the certificate was installed on. The cost, said in `docs/upgrading.md`: changing a record's SSH host to the daemon's address (the same machine, written differently) is a refusal with the remove-and-set-up-again remedy, like any alias Jen cannot equate. Jen's own setup has always refused a bind that is a name, so no record Jen can issue is affected in a way the operator could not already see; the tightening closes a class at no cost.

**A recovery judges the record as a group.** With Jen's CA damaged and the acknowledgment given, a record for a server whose SSH host had been moved to another machine could still become a rotation target when only its previous pair remained, or when files remained and no certificate did: the override that turns an unusable record into a target ran before any question about the host, and the question read only the live certificate. The destination is now asked of the certificate that represents what the host holds, by the rule the host-material check already uses (the current copy; the previous pair when the current one is missing, unreadable or marked as not the host's; never a staged one), and a group with files and no certificate is refused with a sentence of its own. A server with no files at all keeps the recovery's fresh pair, by design.

**A rotation's bookkeeping is written before its first remote change.** A rotation must leave a note for every record it does not rotate whose daemon may depend on the CA it replaces (a parked server, left-over files, a record the operator forgot). Those notes were written after the new CA was promoted, their results ignored: a database that failed at that moment lost the note, with only a warning beside the success line. A new note category, `rotation-pending`, is now written and read back for each such record before anything is staged (a note that cannot be stored refuses the rotation), finished from Jen's files after the commit by one judgment shared with the orphan case (a malformed certificate is "unknown" in both), left pending and said when the database refuses the final write, named by Health (which only reads), finished from the files by the next Rotate or Forget stale records, and cleared by a rotation that does not commit. Every incident write the route makes is read and an unstored one is audited.

**The setup counts a parked twin and asks about its own record.** The one-daemon check that stops a second record taking over a daemon skipped a record that was not dialed over https; the setup now counts it, while the rotation keeps its exemption (a parked record is not a target). The setup also asks whether its own existing record names the machine the SSH host now names before it stages a new pair, so a pair for a different machine can never become the previous pair a rollback would put back. A removal on a host whose config has no socket left now sets the local record aside, as a removal that took a socket out does.

**A scoped IPv6 address is refused as an SSH host.** The validator accepted `fe80::1%eth0`; a certificate carries `fe80::1`; the comparison kept the scope, so the unchanged record was refused on every rotation with a remedy that looped. The validator refuses a NEW scoped literal with the reason (a host already saved is never re-validated away, so it cannot lock the forms), and the comparison of a certificate's names - not the shared endpoint parser the credential rule uses, where a scope names a different link and keeps two endpoints different - drops a scope, so a record saved before this release compares as its certificate reads.

**Tests and the small ones.** The Lab that simulates the Kea hosts routes a helper call by the machine the record's SSH host names, so a change that lands on the wrong machine is observed, not inferred; three scenarios of the system suite exercise a role-swapped SSH host, a recovery with only a previous pair, and a final note the database could not take. The rollback-wall test gets a previous pair, the swapped-hosts row is a test, the duplicate-daemon row is rebuilt with certificates that name the odd host, Health says "the record is live again" instead of "press Forget" for a forget that did not finish on a server that is dialed over https again, a refused forget no longer also shows the hint to tick the box, and a fact stored but not readable says so. Two earlier pins are inverted by this release's own items and named in their tests: a parked twin used to be allowed to pass the setup, and a removal that found nothing to remove used to touch no file under the SSL directory.

## [5.69.0] - 2026-10-27

*Stable. Everything below shipped beta-first between 2026-10-11 and 2026-10-26.*

**Beta history:** 5.69.0-beta.1, 5.69.0-beta.2, 5.69.0-beta.3, 5.69.0-beta.4, 5.69.0-beta.5, 5.69.0-beta.6, 5.69.0-beta.7, 5.69.0-beta.8, 5.69.0-beta.9, 5.69.0-beta.10, 5.69.0-beta.11, 5.69.0-beta.12, 5.69.0-beta.13, 5.69.0-beta.14, 5.69.0-beta.15, 5.69.0-beta.16, 5.69.0-beta.17, 5.69.0-beta.18, 5.69.0-beta.19, 5.69.0-beta.20, 5.69.0-beta.21, 5.69.0-beta.22, 5.69.0-beta.23, 5.69.0-beta.24, 5.69.0-beta.25, 5.69.0-beta.26, 5.69.0-beta.27, 5.69.0-beta.28, 5.69.0-beta.29, 5.69.0-beta.30, 5.69.0-beta.31.

An operator on 5.68.0 upgrades the normal way, `sudo ./install.sh` on the new tarball or the in-app updater, and only one step is yours. Two core migrations (35 and 36) run by themselves on the first start, each guarded statement by statement so an interrupted upgrade finishes on the next start; neither needs anything from you. **Press Update helper once on every Kea host** (Settings → Kea → SSH, which then shows build 18): the helper on the Kea host now bounds what it does as root, and Jen refuses to turn investigation logging on below that build and says so. Everything else in this release is on Jen's side. `docs/upgrading.md` walks through what you may notice, section by section.

### The Kea host helper bounds what it does as root

Everything the helper reads or connects to on the word of a Kea config is the daemon's account to influence, on a host where `/etc/kea` belongs to that account. A control socket's credential files are read only when they meet one rule (a regular file directly in `/etc/kea`, one link, owned by root or Kea's own account, writable by neither group nor everyone); a unix control socket is used only under `/run/kea`, `/var/run/kea` or `/tmp`; a symlink at a config, log or TLS path is refused instead of followed; a config anyone could read is tightened the next time Jen writes it; and a restore that cannot be held up stops after two minutes and fails its tick loudly rather than hanging.

### Jen's own side, after the whole-tree audit of 5.68.0

The audit read every route as four accounts, every template in a real browser, and every background job, query and migration. Access control: the database cards are the superadmin's, a password change signs out the account's older sessions, and the places where a caller could do or learn something their role or subnets never gave them are closed. Data and the clock: every database session runs in UTC, so SQL's `NOW()` and Python's clock are one clock; a sweep can no longer resolve what it had just recorded; one malformed hardware address no longer freezes device tracking; migration 35 removes the legacy plaintext Telegram keys the encrypted channel table replaced long ago, and migration 36 adds the column the Problems inbox needed. The interface: every page opened as four accounts is now a permanent test (the tour), and the pages you may see differently are listed in the upgrading page. The loose ends: seven plugin updates and a safer SSH key button. Where Kea's log is: a `kea-dhcp4` logger that writes to the journal is recognized and said, with a new field for the path. The DDNS card moved to Settings → Kea, beside the D2 control socket it configures.

### One credential rule: a secret is used only at the host it was typed for

Nine releases closed one defect in its forms: a saved secret reaching a host its owner never named, through a fallback written in a different place each time (`[kea6]`, `[d2]`, `[kea6_db]` and an additional server inheriting the Kea API's password, a token kept across a provider change, cached evidence kept across an endpoint change). Now one resolver decides which secret goes to which endpoint, and what it returns, URL, user and password together, is exactly what the transport sends. Where Jen reaches a Kea server is a superadmin's setting, held where the writes pass. Every exemption in the rule is written down as a row before it is code. "No password" means no user, and no authentication sends no header. A changed endpoint asks for its password; a replaced Kea host starts afresh and its earlier problems read "earlier host". The Remove-socket forms infer nothing: they ask for what they cannot derive. A name is compared exactly, without DNS, and a dot is a different name. The upgrade copies the primary's password into each additional server once, so nothing you had stops working.

### Direct sockets and the Kea CA: one transaction, proved end to end

A TLS or socket operation is one transaction. Jen writes its own recovery state first; every step after the first remote change is proved or the operation stops; a failed probe puts the daemon's control sockets and certificate back exactly as they were; and "undone" means the endpoint Jen dials answered as the right daemon with its own credentials. Whatever cannot be proved is a durable incident on Servers and in Health until a later operation proves it or a superadmin acknowledges it; a recovery note Jen cannot read is set aside, never overwritten. A rotation knows every endpoint on Jen's CA before the first remote change, by certificate and never by a path string, and refuses when Jen holds no record of an https endpoint's certificate. Jen's identity to a daemon, its CA bundle and its client pair, is proved against every endpoint before it is replaced; a copy of Jen's own CA or client certificate under another path is refused. A damaged CA or client pair is a recovery condition, never "no CA yet": https setup refuses, Prepare still works, and the acknowledged Rotate is the one way out, repeatable when it fails. A CA is healthy when the daemon's own verifier accepts what Jen issues from it, for both purposes, judged by one function for the live and the prepared CA; a healthy CA that cannot issue for an address is told so with the action that works. One daemon is one rotation target. A certificate record is the group of its files and carries its destination: the SSH host is the machine the helper modifies, and a record is the daemon's only when it names that host on its own and the address on its own. A server that is configured but not dialed over https is parked, never forgotten while its socket exists, and a daemon a rotation leaves on a replaced CA is shown on Servers; stale records can be forgotten, and a forget stores its fact before it deletes anything. A refused rotation leaves every record, every daemon and every file as it was.

### How this release was made

Thirty-one betas for one minor release came from a review loop with no exit condition. The method that replaced it is written down: `docs/RELEASE_AUDIT.md` (the pre-reviewer executing pass that every tag gets before its archive goes to the reviewer, and the reviewer's own method folded in), `docs/SAFETY_INVARIANTS.md` (every rule this release learned, with the test that fails when it breaks) and CLAUDE.md rule 11 (promotion is judged against the threat model). Registered for 5.69.1, none a defect in a supported configuration: a damaged-CA recovery judges only a record's live certificate, not a surviving previous pair; an IPv6 SSH host written with an interface scope is refused on rotation; a second record set up on a parked daemon's machine is not refused; a rotation writes its notes about parked daemons after the commit rather than before the first remote change.

## [5.68.0] - 2026-10-10

*Stable. Everything below shipped beta-first between 2026-10-04 and 2026-10-10.*

**Beta history:** 5.68.0-beta.1, 5.68.0-beta.2, 5.68.0-beta.3, 5.68.0-beta.4, 5.68.0-beta.5, 5.68.0-beta.6, 5.68.0-beta.7, 5.68.0-beta.8, 5.68.0-beta.9, 5.68.0-beta.10, 5.68.0-beta.11, 5.68.0-beta.12, 5.68.0-beta.13, 5.68.0-beta.14, 5.68.0-beta.15, 5.68.0-beta.16, 5.68.0-beta.17, 5.68.0-beta.18, 5.68.0-beta.19, 5.68.0-beta.20, 5.68.0-beta.21, 5.68.0-beta.22, 5.68.0-beta.23, 5.68.0-beta.24, 5.68.0-beta.25, 5.68.0-beta.26, 5.68.0-beta.27, 5.68.0-beta.28, 5.68.0-beta.29, 5.68.0-beta.30, 5.68.0-beta.31.

An operator on 5.67.0 upgrades the normal way, `sudo ./install.sh` on the new tarball or the in-app updater, and only one step is yours. Five core migrations (30 to 34) run by themselves on the first start, each guarded statement by statement so an interrupted upgrade finishes on the next start; none needs anything from you. **Press Update helper once on every Kea host** (Settings → Kea → SSH, which then shows build 17): the helper on the Kea host carries fixes Jen cannot make from its own side. The configuration check runs as the account the Kea unit names, on a private copy; every file the helper writes is private from its first byte; a new Kea config is never world-readable; and investigation logging needs build 17. Investigation logging on demand is early access and off until a superadmin switches it on under Settings → Kea, so nothing changes for you unless you want it. The Problems inbox starts by itself: a core job reads each Kea server's log and the lease database every five minutes. Plugin updates (seven of them, all of which need 5.68.0) are offered under Settings → Plugins. A subnet-scoped account now sees an IPv6 subnet only through the IPv4 subnet it is paired with, the third field of its `[subnets6]` line, so if scoped users lose IPv6 rows, give those subnets a pairing. The Alert Log now keeps 180 days and audit retention really deletes, on the first nightly cleanup after the upgrade (an old box loses its oldest rows). Expired leases stop counting as current everywhere; pool use is measured from the leases inside the pools, and the capacity forecast waits for a few fresh snapshots before it speaks again. `sudo ./install.sh --configure` now merges its answers into the live file, keeps the Kea connection it does not ask about, and stops, unless you add `--change-endpoints`, when an answer would change which Kea Jen reaches. Take a fresh recovery bundle afterward. The long form, with every item, is `docs/upgrading.md`.

### The Investigation page

The Investigation page (`/client`) used to be known only to people who had read the code; it is now one click from every row that names a client. The *Investigate* action is written by exactly one macro (`templates/_investigate.html`, with a JavaScript twin for the dashboard widgets that are built in the browser), a scan test refuses a template that prints a MAC without it, and it now sits on the dashboard's recent leases, events feed, top devices and alert strip, on the Alerts log and in the Timeline header. The search box goes straight to the client for one whole MAC, IPv4 address or, with IPv6 on, IPv6 address or DUID, and a fragment still lists results.

It accepts IPv6 addresses and DUIDs: an address resolves through the lease table or a v6 reservation to the DUID that holds it, delegated and excluded prefixes included, and the MAC that carries the subject into the device, IPv4 leases and Timeline is either the one Kea captured or the one a DUID-LL or DUID-LLT embeds, and the page says which. A seventh tab, *Changes*, lists the config revisions (the newest fifty per server) that moved anything on the client's path: its subnet, shared network, pools, classes, reservation and the global options, lifetimes and timers that apply to every client, with who changed it and whether it was Jen or a hand edit on the host. The DNS tab judges every reservation and lease the caller may see, not the first record. The last alert about a client is shown to a restricted admin when the client is in a subnet they may see, as type, status and time, never the message.

Plugins contribute through a new hook, `register_investigation_provider`, exported from `jen.plugin_api` (the API version stays 3): each bundled plugin adds a card about the client, such as the switch port its MAC sits on, whether it answers a ping, its DNS records or the scan's last view, and a card that needs a look says so on the line at the top of the page. A provider is handed the client Jen has already resolved and authorized, and runs inside a one-second budget that is enforced on a shared pool, so a hung provider cannot hold a web worker. Stored objects follow one rule everywhere: a favorite, a tracked device or a switch position belongs to the subnet it was stored in, and where the client is now never widens access, on the cards and on every page, route and API of Wake & Actions, Switch Port Locator and Presence.

### Explain and Trace

Explain used to evaluate a client from its MAC alone, so every class that reads the vendor class, user class, hostname, client id or relay options came back undecided. It now builds the client Kea actually saw, from the lease row, the lease's extended info, what Kea's log says and what was typed, and a card lists every input with its source. A full pool is a verdict with the next eligible pool and its free count; a reserved address held by a different client names the holder. What Kea's log carries at each level was measured on real daemons rather than assumed.

The evidence is current and coherent: one exchange, found by Kea's transaction id, rather than a class list from one request and a packet dump from a different one; the HA-active server's log first and then the rest, taking the newest exchange by each host's clock offset; option 77 and the circuit id compared as the bytes the client sent, in the length-prefixed wire form real Kea matches; a lease that is expired is not "the current lease". Servers it could not read are named even when a second server answered, the servers are read at once inside one budget instead of one timeout each, and the evidence survives a configuration reload because servers are identified by id. Trace's live watch re-reads every three seconds for ten minutes, costing the Kea host one tail per server however many people watch.

### The Problems inbox

Nothing in Jen used to say "these clients had trouble in the last hour". A core job now joins what the log names on every NAK, decline and failed DNS update with the lease database's declines, and **Network → Problems** lists one entry per client, newest first, with a dashboard widget and Investigate links. A row is attributed by the subnet its own event names, kept per client, kind and subnet; its times are Kea's own, corrected by the host's measured offset from UTC; and a line read twice is one event, through a per-server watermark that survives log rotation. The `client_problems` alert is opt-in per channel and fires when one client has the same kind of trouble `client_problem_threshold` times (default 3) within an hour, at most once per client and kind per day; it is recorded as sent only when a channel took it, and a failed delivery is retried from what qualified it. A Health row tells a sweep that could not read from a quiet network.

### What a scoped account sees

A scope is a list of IPv4 subnets and an IPv6 subnet has an id space of its own, so the one honest rule is written once in `jen/services/access.py`: an unrestricted account sees every IPv6 subnet, a paired subnet is visible exactly when its IPv4 subnet is, an unpaired one is for unrestricted accounts only, and a subnet that is not in Jen's map is visible to no one. Every IPv6 page, search and API now uses it. The About page lists only the subnets the caller may see, an Explain of a client with a lease in a hidden subnet confirms nothing, and a denial and a not-found are one message. A stored object is judged by its own subnet and a hidden object never changes a visible answer.

### One definition, every use

An expired lease still counted as active in twenty-eight query lines across twelve files and seven lines in four plugins, because Kea keeps a state-0 row past its expiry until reclamation; the definition now lives in one module and a test walks the whole tree. Pool size is the whole subnet's, CIDR pools included, and pool use is the number of leases inside the pools on every surface that shows or alerts on it (nine of them, among them the dashboard, Health's pool check, the forecast, the exhaustion and utilization alerts, the Prometheus ratio and Reports; the history gains a `pool_used` column). Threshold alerts keep a transition state that survives a restart, so an upgrade does not resend what is already known. Attempted, delivered and recorded are different states: a warning no channel took is not marked sent, a recovery nobody received is retried with backoff, and the daily summary is recorded only when a channel took it.

### The privileged boundaries

Every secret is private from its first byte, on the Jen host and on the Kea host: `jen.config`, the SSL key and the encryption keys, the helper's validation copy, a new Kea config, the restore tool's writes, and the installer's own files, none resolved through a parent the service account owns. The config writer holds one lock for its whole read-modify-replace, the installer honors the same file lock, and `--configure` merges into the live file; a lock that cannot be opened fails closed. The certificate set is committed as a set and put back byte for byte on a failure. Migrations prove their own end state and finish after an interruption. Author Kea Config writes every server or none. The helper's builds 11 to 17 run the configuration check as the account the unit names (a defect since 5.66.0 meant a Kea from ISC's packages could not have its config validated through the helper at all), resolve one identity, add `remove-config` and swallow no failed chown.

### Background work that tells the truth

Health reports what is proven: workers that are alive, the age of the last dispatch, job outcomes, a plugin job that wedged, and a retry that actually ran. Retention touches Jen's own database whether or not Kea answers; the Alert Log keeps 180 days, `lease6_history` is written when IPv6 is on and pruned when it is off, and the audit log's retention, which had been deleting by a column that does not exist, works. A failing settings reload costs one attempt rather than twenty seconds per read, and the per-subnet state of a removed subnet or server is cleared.

### Investigation logging on demand (early access)

An admin who may see every subnet can turn the `kea-dhcp4` logger to DEBUG 55 on one server for 5, 15 or 60 minutes, the level at which the classes Kea assigned and the packet's options appear. The marker on that same logger entry records when it ends and exactly what to put back, the change goes through the checked path with a reload rather than a restart, and the Kea host owns the restore: the helper arms its own systemd timer and puts the logger back at the deadline whether or not Jen, its database or its settings are there, and records the restore only when the running daemon itself answers, on its control socket, with the restored logger. Jen's record is display and audit. It is off by default (`investigation_logging_enabled`, a superadmin toggle under Settings → Kea) because it is a diagnostic that touches a production daemon; a session already running is always restored and shown, whatever the toggle says.

### The sweeps and the model test

Whole-repository source sweeps (S1 to S10) refuse a secret written by a plain `open`, a `.prev` made anywhere but the one function, a migration statement without its own guard, a swallowed `chown` in the helper, and an empty return on a safety path that is not on a reviewed list. A seeded random walk over every operation and fault of investigation logging checks eleven invariants after every step. `docs/SAFETY_INVARIANTS.md` lists each rule with the tests that fail when it breaks, and `docs/RELEASE_AUDIT.md` is the procedure run on a release's diff before it goes out. The compatibility suite probes real Kea 3.0, 3.2 and 3.3 images, including the daemon's own control socket, and the system suite gained scenarios 16 to 21.

### Docs

The user guide's "Investigating a client" section is rewritten, with what Explain can and cannot know and the investigation-logging section; troubleshooting gains the Kea host's entries; `docs/ARCHITECTURE.md` records each tradeoff; and `docs/upgrading.md` is the long form of the paragraph above.

## [5.67.0] - 2026-10-04

*Stable. Everything below shipped beta-first between 2026-09-30 and 2026-10-04.*

**Beta history:** 5.67.0-beta.1, 5.67.0-beta.2, 5.67.0-beta.3, 5.67.0-beta.4, 5.67.0-beta.5, 5.67.0-beta.6, 5.67.0-beta.7, 5.67.0-beta.8, 5.67.0-beta.9, 5.67.0-beta.10, 5.67.0-beta.11, 5.67.0-beta.12, 5.67.0-beta.13, 5.67.0-beta.14, 5.67.0-beta.15, 5.67.0-beta.16, 5.67.0-beta.17, 5.67.0-beta.18.

An operator on 5.66.0 upgrades the normal way — `sudo ./install.sh` on the new
tarball, or the in-app updater — with no manual step required. The upgrade runs
one core migration, `plugin_tables` (migration 29), which is idempotent, backfills
nothing, and runs by itself on the first start. `jen.config` is not re-moded by
the upgrade itself: it becomes `0600` the next time Jen saves it (any Settings
save), or now with `sudo chmod 600 /etc/jen/jen.config`. The layout check that
runs on every privileged install and update now refuses an application directory
whose existing parent is writable by group or world and names the directory
(`sudo chmod go-w <it>`; Ubuntu's own `/opt` is `755`, so almost nobody sees
this). Kea's API, database and hosts are no longer asked by `install.sh`; a fresh
install connects them from `/setup` after first login, and an existing install
has nothing to do. Two things are worth a look, because they are older than this
release: if you ever restored or migrated Kea reservations through Jen — on 5.66.0
or earlier — the Health Center row *Kea reservations have plausible identifiers*
and the repair page under Settings → Databases → Import find any identifier that
was stored as the text of its own hex; and take a fresh recovery bundle and a fresh Kea reservation
backup once you are on this release, since they now carry what the older ones did
not (the bundle: the new plugin-ownership record and an uninstalled plugin's tables;
the Kea backup: IPv6 reservations, with binary values tagged). Older files still
import. If you ran an earlier 5.67.0
pre-release and used the setup wizard's Connect step, re-submit it once: it used to
save a Kea daemon's own control socket as Control Agent mode. The long form, with
every item, is `docs/upgrading.md`.

### The first hour

`/setup` is a six-step wizard a superadmin lands on once, the first time they log
in with Kea not yet connected: connect Kea, see what it found, install the Kea
host helper, capture a baseline, make a recovery point, investigate a first
client. Every step can be skipped and picked up later from Getting started, and
the wizard calls the same code Settings does — no new privileged path.

The Connect step tests what it saves. It asks what answered (a Kea daemon's own
control socket answers a command carrying a `service` field exactly as it answers
one without, so every Kea 3.2 site had been saved as Control Agent mode) and keeps
the mode already saved for a URL it cannot identify. The URL you typed is the one
tried and the one blamed; ports are guessed only when none was given and IPv6
literals stay bracketed. It shares one TLS-aware probe with Settings, so a private
CA or a client certificate works here too, and the Kea database gets its own port
and CA fields (`[kea_db] port` and `ssl_ca`, honored by every connection the
application makes). The connection pool is rebuilt when Connect saves.

What Jen found is reported truthfully. DHCPv6 is checked against a real
`kea-dhcp6` answer before anything v6 is offered, and enabling it merges into
`[subnets6]` instead of replacing it. Subnet names survive a second run (an
existing name is kept when the id and network still match, and anything Kea no
longer reports is an explicit unchecked removal). High-availability peers and the
servers Jen manages are two facts, with an **Add this peer to Jen** action. An SSH
failure is a message naming the user, host and reason rather than a server error;
the recovery step is done only once a bundle has really been downloaded, and
offers **Continue** when it has. Getting started links an administrator only to
pages an administrator may open.

### The installer

A fresh install can be scripted: `sudo ./install.sh --answers <file> --unattended`
drives the wizard from a `KEY=value` file using the same `JEN_*` names as the
Docker path (parsed, never sourced; spaces around `=`, quotes and `export` are
accepted). A failed connection test is a real choice. **Jen's own database cannot
be skipped**, because Jen runs its migrations against it before serving anything
and a service without it restarts every five seconds for ever: the menu is retry,
edit, install MariaDB on this machine, or quit, and an unattended install whose
database does not answer stops with the SQL and a reason. With `y` at the prompt or
`JEN_DB_INSTALL_LOCAL=yes`, and only for a local host, the installer installs
MariaDB, starts it, creates the database and user and tests them; `uninstall.sh`
never removes it. Everything the installer runs (`apt-get`, `pip`, the virtualenv,
`systemctl`, `mysql`) writes to `/var/log/jen-install.log`, a failing step prints
the last twenty lines, and apt no longer scrolls through the progress line.

Where things live is a choice: `--app-dir`, `--config-dir` and `--data-dir` (or the
matching answers-file keys) relocate a fresh install, recorded root-owned in
`/etc/jen-layout.conf`. One checker in `jen-update-root.py` validates the layout
for the installer, the in-app updater and the uninstaller; the systemd unit is
rendered from a template with the chosen paths, and a relocated install no longer
writes the default paths into its own config or pages. Install versus upgrade is the
checker's decision (a recorded layout, a marker, or Jen's own content), an existing
`jen.config` is kept unless `--configure` is given, and the uninstaller uses the
checker that ships beside it and at its last level also removes the root updater and
its two units. `--restore` and `--rollback` export the whole layout, a failed
verification rolls an upgrade back, a fresh install writes its layout record last,
the pre-upgrade backup is the application's own streamed primitive run as the
service user and says exactly what it wrote, and the installer sets `umask 022` and
takes secrets on standard input. `jen.config` is `0600` for good.

### Deployment truth

Whether Jen runs under systemd, in a container or from a checkout is answered in
one place, `jen.services.runtime.deployment()`, never from `JEN_ROOT` (which the
rendered unit sets too, so a native install had been diagnosed as a container: the
Update button and the plugin install path were wrong). Docker and Podman both count
as containers, and "Save & Restart", a port change and a certificate change restart
by deployment — the exact command the sudoers file grants, a stop of the gunicorn
master under a container, or an honest instruction to restart by hand. The
root-privileged updater runs the real layout checks on both entry points and
Settings → Health shows an "install path is trusted" row. A Docker container with no
Kea configured now boots (a config is written whenever Jen's own database is
configured). Eight pages that printed a literal `/opt/jen`, `/etc/jen` or
`/var/lib/jen` render the layout's directories, the installer and `run.py` write the
`[ddns] dns_provider` key the application reads, and the image ships `contrib/`.
`docs/manual-install.md` is rebuilt around `jen-update-root.py --render-unit` and is
run, command by command, by CI.

### Kea data that survives

Kea's binary columns used to come back as text — in every earlier release. An
export wrote each binary value as a bare hex string and nothing decoded it, so a
restore, an import or a migration stored the six-byte MAC `34:13:43:e6:0e:2a` as the
twelve characters `341343e60e2a`; the row looked right and Kea never matched the
client. Export format 3 writes `{"$bin": "<hex>"}` and the importer decodes by the
target's own column types (older files still import: a bare string bound for a
binary column is decoded as hex, and a value that is not hex refuses that table,
naming the column and row). A migration copies the driver's own bytes. The Kea
backup is now every reservation, IPv4 and IPv6, with its host-scoped options,
streamed row by row; leases stay a separate explicit export.

The repair for damage already done is a Health row and a superadmin page that
preview and fix exactly the rows you tick. It is careful: a hardware address or
DUID of plausible shape is offered ticked, a client-id (opaque; some clients really
send their MAC as text) only with lease corroboration, else listed unticked or
left alone, and fixed-width DHCPv4 option values that look like hex text are listed
unticked for review; text options and the DHCPv6 tables cannot carry the damage and
are never listed. Kea 3.x stores IPv6 addresses in `lease6` and `ipv6_reservations`
as `binary(16)`, which the IPv6 pages printed as raw bytes and could not search;
every reader now converts them (a whole address is an exact match, a fragment is
filtered over both spellings), and global search filters every IPv6 reservation of a
subnet before it caps the list.

### Database moves that cannot destroy what was there

A migration used to create tables with `IF NOT EXISTS`, record every table as
created, and on failure drop them all, including a freshly initialized Kea target's
own. A Jen migration now needs absent target tables and refuses an empty selection;
a Kea migration copies data only into an initialized database of the same schema
major version, in one transaction with plain inserts, verified per table, and copies
a reservation's own host-scoped options only (never the config backend's global,
subnet, pool or class options), saying how many it left behind. A Kea import matches
reservations by identifier, type and subnet — never by the id in the file — inserts
without ids, updates in place instead of `REPLACE`, replaces only the child tables
the file contains, and treats only a duplicate key in skip mode as skipped; anything
else aborts, rolls back and names the table and row, never a value. The reservation
backup exports exactly the host-scoped options, one fixed query per table, shared by
the export and the migration.

### Restores that keep their word

Replace mode restores with a plain `INSERT` and reports the count the server
confirms, where `INSERT IGNORE` stored a coerced row and counted it; a strict mode
(always on for `install.sh --restore`) fails on a missing table, a count mismatch or
a skipped row, and a plugin whose code is present that loses data now fails the
restore with a rollback unless `--lenient-plugins` is given. The Databases import
page's replace mode takes a snapshot first and puts the database back on any
failure, plugins included; merge mode takes none and says so. A scoped restore of a
parent table takes its dependents or is refused. Which database tables each plugin
owns is persisted (`plugin_tables`), so an uninstalled plugin's data stays in every
backup, bundle, snapshot and migration and is reconnected on reinstall. An export's
envelope is validated before use (`not a Jen export: <reason>`, `format` bounded,
gzip detected by its first bytes, plain JSON accepted), and an enabled backup
schedule must back up something. The restore messages say what is true: a plugin
whose code is absent keeps its data in the bundle and returns when the plugin is
reinstalled and the restore run again.

### Reports

A projection is drawn for every trend, rising, flat or falling, clamped between zero
and the pool, as a dashed line that continues a thin *Total active* line; where
there is nothing to project the dataset is not added (a hidden dataset's legend
label is drawn struck through) and one sentence says why. The sentence on each card
carries the horizon for falling and flat trends.

### Security audit fixes

An audit of the layout, installer and wizard work found seven problems, all in
shipped code. The installer built the whole app as root through two inline snippets
(a plugin planted by a compromised service account would have been imported as uid
0; they now run as the service user and a test refuses any that do not); the
root-owned layout marker was written by following a symlink in a service-owned
directory (now written through an atomic swap that never walks a symlink); an
upgrade's rollback snapshot of root's own files lived in a service-owned directory
(moved under the root-owned tree); the updater never ran the layout checks four
documents said it ran; a recovery bundle's freshness check compared an aware and a
naive clock and could 500 the wizard; and one oddly named subnet could break every
later subnet change (an untouched legacy name is left alone, an unstorable one is
repaired and logged).

### Tests and CI

CI can fail now: every workflow step runs under `bash -eo pipefail`, negated and
piped `grep` assertions that could not fail are explicit checks guarded by a test,
and the upgrade from the latest stable is its own job on a clean runner with the
stable version pinned, the signature checked against the repository's key, and the
stable release's own updater driven through its real `main()` for the first hop. The
install job runs the real installer on both Ubuntu releases against a real MariaDB
and a real `kea-dhcp4` — fresh install, relocated life cycle, `--repair`, every
uninstall level, a refused layout, an unreachable database that must stop loudly —
and a separate job on a machine with no database server proves the installer can
install MariaDB, create the database, keep apt off the screen and leave the server
alone on uninstall. A kea-compat module drives Jen's import, merge, overwrite and
migration against ISC's real schema on Kea 3.0.3, 3.2.0 and 3.3.1 and records the
column types the IPv6 readers rely on; the unit suite's Kea tables are ISC's own
definitions (unique keys, foreign keys, lookup tables, binary address columns). New
system scenarios cover the failing restore, and a browser journey walks `/setup`.
Source guards refuse a hardcoded layout path, root-run application code, a deployment
decision read from `JEN_ROOT`, and an installer function that ends in a bare
`[[ ]] &&`.

### Docs

`docs/upgrading.md` is the 5.66.0 to 5.67.0 page. The README is rebuilt around one
sentence of positioning with a feature matrix and a compatibility table generated
from CI and guarded by a test, ISC Stork claims checked against ISC's own pages,
release badges sorted by version, and `docs/about.md` and `docs/features.md` for
indexers and evaluators. The runbooks gain the relocation procedure, the
administrator's guide the installer, import, restore and migration contracts, and
troubleshooting every refusal and its fix.

## [5.66.0] - 2026-09-30

*Stable. Everything below shipped beta-first between 2026-09-23 and 2026-09-30.*

**Beta history:** 5.56.4-beta.1, 5.57.0-beta.1, 5.57.1-beta.1, 5.58.0-beta.1, 5.58.1-beta.1, 5.58.2-beta.1, 5.58.3-beta.1, 5.59.0-beta.1, 5.60.0-beta.1, 5.60.1-beta.1, 5.61.0-beta.1, 5.62.0-beta.1, 5.62.1-beta.1, 5.63.0-beta.1, 5.64.0-beta.1, 5.65.0-beta.1, 5.65.1-beta.1, 5.65.2-beta.1, 5.65.3-beta.1, 5.65.4-beta.1, 5.65.5-beta.1, 5.65.6-beta.1, 5.65.7-beta.1, 5.65.8-beta.1, 5.65.9-beta.1, 5.65.10-beta.1, 5.65.11-beta.1, 5.65.12-beta.1, 5.65.13-beta.1, 5.66.0-beta.1, 5.66.0-beta.2, 5.66.0-beta.3, 5.66.0-beta.4, 5.66.0-beta.5, 5.66.0-beta.6, 5.66.0-beta.7, 5.66.0-beta.8, 5.66.0-beta.9.

An operator on 5.56.3 upgrades the normal way — `sudo ./install.sh` on the new
tarball, or the in-app updater — with no manual step required. There is no core
migration, no new dependency, and no sudoers change. `jen-kea-helper` stays at
whatever version it's already running on every Kea host until you press
**Update helper** in Settings → Kea → SSH, the same as always; a host still on
helper v5 or older needs the legacy `NOPASSWD: /usr/bin/python3` grant present
for that one press, exactly as a fresh install always needed it, and never
again afterward — updates from there on are verified by a release signature.
Five plugins are newly bundled alongside the existing IPAM Lite and Network
Discovery — Host Watchdog, Local DNS Sync, Switch Port Locator, Wake & Actions,
and Presence — each an opt-in install from the Plugins page that does nothing
until enabled. A recovery bundle or scheduled backup taken before 5.66.0-beta.5
holds no bundled plugin's data, even though the plugin itself shows as
installed again after a restore; take a fresh backup or bundle once you're on
this release. The public `/api/v1/health` endpoint — unauthenticated by design,
polled by the self-updater and a restore — answers with `jen_version` alone.

### Plugins and the plugin API

Plugin API v3 (5.57.0) opened five things a plugin previously had no way to
do: writing to the events feed and Timeline, registering an alert type, adding
row actions to Leases/Reservations/Devices, a Bearer-authenticated API route
under `/api/v1/plugins/<id>/…`, and a search-results provider. Five new
plugins were bundled on top of it across round 5: **Host Watchdog** (uptime
probing with alerting), **Local DNS Sync** (pushes DHCP names to Pi-hole,
AdGuard Home, or an Unbound export), **Switch Port Locator** (SNMP: which
switch port a MAC is plugged into), **Wake & Actions** (a Wake-on-LAN button
plus a favorites page), and **Presence** (publishes online/offline state to
Home Assistant, MQTT, or a plain HTTP endpoint).

A wide review pass then moved every bundled plugin — all seven — onto a set
of shared helpers (subnet resolution, MAC normalization, search scoping,
JSON body parsing) in place of each plugin's own private, drifted copy, and
fixed a shared bug shape found while doing it: a search provider's own result
limit ran before its subnet filter, not after, so a restricted caller's own
match could be crowded out by matches they can't see. Every bundled plugin's
own tables are now included automatically in every export, scheduled backup,
and recovery bundle — previously silently excluded. A box that can't take a
plugin's update because it needs a newer Jen is now told to upgrade Jen first,
rather than being offered an update that only fails partway through.

Host Watchdog's scheduled probing has never actually recorded a check, on any
install, since it first shipped — its due-target query never fetched the one
column the selection logic needed, so the schedule silently skipped every
target forever, while manual "Check now" worked correctly the whole time.
Fixed in Watchdog 1.0.5. A new test now runs every bundled plugin's periodic
job once against a real app and database and confirms it actually writes
what it's supposed to.

### Who can see what

A repeated pattern across the bundled plugins: a route authorized access on
one thing — a subnet id typed into a query string, or nothing at all — and
then acted on another, a MAC or address's real subnet, reading "no
attributable subnet" as "allow." Closed plugin by plugin across a sustained
audit: Wake & Actions, Presence, Switch Port Locator, Host Watchdog, Local
DNS Sync, IPAM Lite, and Network Discovery each had at least one route fixed.
The Client Investigation page (new this window) had its own version of the
same gap — an ambiguous hostname, an address held by a lease outside the
caller's subnets, and the overview tab's alert line could each expose
something about a subnet a restricted user can't see — all closed. The
authorization matrix that catches this class of bug is now enforced by CI
rather than convention: every route touching a client is required to be
either decorated as part of that surface or explicitly justified elsewhere,
and the check runs against every bundled plugin with a real database. Add
Reservation no longer silently opens on the first subnet in the list when it
can't resolve where a device actually is.

### Kea hosts

The Kea host helper can now update itself. A signed `update` op — verified
with `ssh-keygen -Y verify` against the project's own release key — replaces
needing the legacy sudo grant for every update; a host takes one last hop
through the legacy path to reach the signed helper, and never needs the grant
again after. This was hardened over several follow-up releases: the helper no
longer trusts `$PATH` for anything it runs including itself, a preflight
check plus an automatic rollback protects every signed install, the build
number and protocol version are checked independently so a version bump can
no longer mask a stale build, and the directory a trusted system binary lives
in — not just the binary itself — is now checked for safe ownership.

Diagnosing a refused legacy-grant update got much more specific: the refusal
now reports what `sudo` actually said instead of a blanket "no grant," and a
**Test legacy grant** button checks on demand. The SSH user Jen connects with
is now derived in exactly one place, used everywhere, instead of two
definitions that could quietly disagree. A capabilities layer now derives
what each Kea server can do — from its version, connection mode, and
recorded helper version — in one place, and every page that used to work
this out for itself asks it instead.

### Changes across servers

A multi-server configuration push that fails partway now reverts every
server it had already written, rather than leaving some on the new
configuration and others on the old one; a revert that itself can't be
applied is reported by name as needing hands. The Servers page banner is now
a list of every unresolved rollback incident instead of one slot a later,
unrelated rollback could silently overwrite — and an unresolved incident is
never evicted to make room for a newer one, short of a 200-incident ceiling.

### Backup and recovery

Recovery bundles moved to a streaming, chunked format: the size ceiling went
from 200 MB to 2 GB, and building or restoring a large bundle no longer needs
roughly three times its own size in free memory. Bundles made before this
change still restore normally. The database export inside a bundle, and a
scheduled or manual backup, now stream to disk one row at a time instead of
building the whole export in memory first — a new "without audit history"
option leaves out an install's largest table. A restore's memory check now
weighs the database already on the box as well as the incoming bundle, and
confirms free disk space for the snapshot before stopping anything. A
scheduled backup is now published atomically — written to a temporary file
and renamed into place only once complete — so a crash or full disk mid-write
can no longer leave a truncated file that still counts toward retention. The
ordinary database import page gained a size limit and the same memory check a
restore already used; it previously had neither.

### Updates and releases

A release build now resolves its tag to one commit SHA at the start and uses
that same SHA through testing, signing, and publishing, rather than trusting
a tag that could move mid-build; the publish step refuses if the tag no
longer names that commit. The one by-hand line an operator is shown for
installing the Kea host helper directly now verifies a signature locally
before installing anything — no unverified fallback exists anywhere in the
app or its docs — and it self-tests what it downloads before installing,
offered only where installing around a refusal is genuinely safe.

### The interface

Sticky table headers, added earlier, never actually worked at all; the real
cause (a scrolling ancestor competing with the sticky positioning) is fixed,
with sideways scroll on a wide table now an explicit opt-in that trades away
the sticky header. Keyboard focus visibility, a skip-to-content link, a
progress indicator for slow requests, and a wide-monitor layout for the
multi-tab Settings pages were all added. The public health endpoint no longer
waits on a live Kea call — it used to take up to twenty seconds to answer
with Kea unreachable, occasionally fooling the self-updater's own health
check into rolling back a perfectly good update.

### Docker

The shipped Docker image has failed to start at all since gunicorn arrived —
including the prior stable release itself — for want of a working directory;
fixed, with a system-test job that boots the shipped compose file so this
can't regress unseen. The image now installs `nmap`, `iputils-ping`, and
`snmp` so Network Discovery, Host Watchdog, and Switch Port Locator work
inside a container, and hides the self-update and Restart controls that
don't apply without systemd.

### Tests and CI

A new real-process system-test suite drives sixteen boundary scenarios — a
partial rollback, a resolver stall, an updater killed mid-update, a broker
going silent, a full recovery restore with every bundled plugin's data, and
more — against a real Docker Compose stack of Jen, two Kea hosts, and
MariaDB. The plugin authorization matrix now runs against every bundled
plugin with a real app and database, checking both that a restricted caller
is refused and that an unrestricted one gets a real answer. A raw-exception
scanner, previously limited to Jen's own routes, now covers every bundled
plugin and fails the build on a newly introduced leak of database or socket
detail into a user-facing message.

### Docs

`docs/runbooks.md` is new: four standalone procedures for rotating the
helper signing key, recovering from a signed-but-broken helper build,
installing the helper by hand on a host with no route to the internet, and a
full scratch-VM restore drill. `docs/upgrading.md` is new: a living page for
an operator still on the last stable release, one section per thing they'd
actually notice coming forward, kept current by a test that fails when a
later release adds something an operator would notice without a matching
section. `docs/ARCHITECTURE.md` now names the application's entire
unauthenticated surface and the reason each route is on it.

## [5.56.3] - 2026-09-23

Stable. The UI round; everything below shipped beta-first between
2026-09-21 and 2026-09-23.

**Beta history:** 5.50.0-beta.1, 5.51.0-beta.1, 5.52.0-beta.1, 5.53.0-beta.1,
5.54.0-beta.1, 5.55.0-beta.1, 5.55.1-beta.1, 5.55.2-beta.1, 5.55.3-beta.1,
5.56.0-beta.1, 5.56.1-beta.1, 5.56.2-beta.1, 5.56.3-beta.1.
Upgrading from 5.49.0 is automatic (`sudo ./install.sh`, or the in-app
updater): migration 28 (the wider dashboard-prefs column) runs at startup,
and nothing needs doing by hand. Every browser gets the install-default
theme on its first load after the upgrade — the old, permanently-tainted
storage key that used to shadow it forever was cleared on purpose — and
anyone who wants their own look simply picks it once more. The two
bundled plugins, IPAM Lite and Network Discovery, offer their updates
(1.5.2 and 1.1.2) from the registry on the next check.

### Icons and look

- **One icon system** — roughly 600 emoji used as interface chrome (nav
  items, card titles, buttons, status marks, empty states) across 78
  files are now [Lucide](https://lucide.dev) icons from a single inlined
  SVG sprite: consistent across operating systems and themes, and
  colored/sized by the surrounding text instead of baked in. Alert
  message templates keep emoji on purpose (they travel to Telegram,
  Discord and ntfy), now standardized to one glyph per severity.
- **Quick wins** — Doctor groups repeated findings instead of one card
  each; the Kea host helper's version is worded the same way everywhere
  it appears; the Servers page's packet counters no longer overflow
  their card; the dashboard header and the Subnets header buttons each
  settled onto one row.

### On a phone

- **A real mobile layout**, not a squeezed desktop one: a bottom tab bar
  (Dashboard, Leases, Reservations, Settings, More) with a More sheet
  for everything else, a dense two-line row pattern for tables, Select
  mode for bulk actions, a filter bar that collapses into a labeled
  sheet, and an action bar that folds secondary buttons into a "More
  actions" sheet. Every page was converted to it, one at a time.
- **Settings pages collapse** to their first card on a phone, with a
  jump-list of chips that expand and scroll to the one you tapped,
  instead of one very long scroll through every card at once.
- **A touch-navigation bug fixed** that had been there since v2.5.10:
  every link listened for touchstart/touchmove/touchend and navigated
  on touchend unless the finger's movement looked like a horizontal
  swipe, so scrolling past a link and lifting a finger anywhere on it
  navigated — worst on the Settings page, where the tiles are full-width
  links. The same block had also silently broken iOS's long-press link
  preview and Android's link context menu, everywhere, the whole time.
  Removed outright; nothing replaces it.
- **1,699 inline `style=` attributes became 492**, extracted into
  generated utility classes so the phone layout didn't mean rewriting
  every template's styling by hand.

### Dashboard

- **Arrangeable, not just toggleable** — Arrange mode adds drag (desktop)
  and up/down arrows (phone) for widget order and width, and per-subnet
  pin/hide/reorder on the subnet panel, on top of the existing show/hide.
- **Seven more widgets** — Pool Exhaustion Forecast, Packet Health, Kea
  3.2 Readiness, Recent Events, HA State, DDNS Errors and Getting
  Started, each reusing a read another page already makes; a widget
  with nothing to say for a given install doesn't appear at all.
- **The subnet stat grid** now fits four cards per row instead of
  stranding a fourth one alone on its own row.

### Themes

- **A real theme system** replaces the dark/light toggle that had been
  there since v4.4.5: seven built-in presets (Dark, Light, High
  Contrast, Phosphor, Slate, Ember, Retro), a per-user picker, and an
  install-wide custom palette — eleven colors, corner radius, a
  monospace-UI option, a live preview and WCAG contrast warnings. Every
  submitted color is validated server-side against a hex-only whitelist
  regardless of what the client sent; that whitelist is the entire
  injection boundary a saved palette's CSS has to pass, since it reaches
  every page unescaped. The default look is unchanged — Dark is pinned
  byte-for-byte against what it always was.
- **Retro** reads as an early-90s desktop (a teal background behind gray
  panels, a navy accent, beveled borders and a navy title-bar nav) via a
  small fixed CSS string a preset can carry that a custom palette can
  never produce.
- **The install default actually applies now.** It silently never had:
  the picker wrote its own fallback into every browser's storage on the
  very first page load since the theme system shipped, so nothing could
  ever change what a browser showed afterward. Fixed at the root, and
  the picker gained an "Install default" entry to return to it in one
  click. The theme now also applies before the page's own content
  paints, so a non-Dark pick no longer flashes Dark first.
- The Install Default form's missing CSRF field (a plain oversight, not
  an exploitable one — the app correctly refused the unverifiable
  submission) is fixed, with a new test scanning every POST form across
  Jen's own templates the same way an existing one already scanned every
  plugin template.

### Correctness

A second look at the theme and dashboard work above turned up fifteen
smaller things, each verified against the code rather than assumed from
a screenshot: a subnet's name and CIDR reaching the dashboard's
sparkline cards unescaped, inconsistent with the rest of that file; two
dashboard widgets each independently re-running the full Health Center
check when both were enabled at once; a restricted account's Recent
Events widget that could report nothing when older, accessible events
existed past an internal fetch window; a sheet that claimed to be a
modal dialog but never actually trapped keyboard focus or returned it on
close; a preferences value where the string `"false"` was silently
treated as true; a saved custom palette trusted on every load without
being re-checked against the rules it had to pass to be saved in the
first place; a leftover pre-release script enforcing a README policy the
project dropped two years ago; and an installer script that couldn't
read a beta's own version off an upgrade candidate.

### Plugins

- **IPAM Lite 1.5.2** — every write route (save, delete, a range action,
  both steps of a CSV import) used to check only subnet access, never
  the caller's role: a viewer could create, overwrite, delete or
  bulk-import entries even though the interface looked read-only to
  them. A viewer is refused before any write route even looks at the
  subnet or the submitted form, and an import is capped at 2 MB.
- **Network Discovery 1.1.2** — the same gap: a viewer could start an
  nmap scan from the Jen host, and could silence or un-silence the
  rogue-device alert for any MAC, since the known-hosts list has no
  subnet column by design. Fixed the same way, plus a real race where
  two clicks on different subnets while one scan held the shared lock
  could queue a duplicate scan of the second.
- The registry offers 1.5.2 and 1.1.2 to every install's Settings →
  Plugins Update button, and both bundled copies are resynced to them.

### Docs and README

- The README's screenshots are generated in CI, on every run, from a
  fictional homelab dataset — never from a real install — so the
  project's front door never carries a real hostname, a real person's
  name, or the maintainer's own addresses.

## [5.49.0] - 2026-09-21

Stable. The first promotion through the release channels; everything below
shipped beta-first between 2026-09-14 and 2026-09-21.

**Beta history:** 5.32.1-beta.1, 5.33.0-beta.1, 5.34.0-beta.1, 5.34.0-beta.2,
5.35.0-beta.1, 5.36.0-beta.1, 5.37.0-beta.1, 5.38.0-beta.1, 5.39.0-beta.1,
5.40.0-beta.1, 5.41.0-beta.1, 5.42.0-beta.1, 5.43.0-beta.1, 5.44.0-beta.1,
5.45.0-beta.1, 5.46.0-beta.1, 5.47.0-beta.1, 5.48.0-beta.1, 5.49.0-beta.1,
5.49.0-beta.2, 5.49.0-beta.3, 5.49.0-beta.4, 5.49.0-beta.5, 5.49.0-beta.6.
Upgrading from 5.32.0 is automatic (`sudo ./install.sh`, or the in-app
updater): migrations 25–27 (the API-key write flag, packet
statistics, the event stream) run at startup, and nothing needs doing by hand.
A Kea host's `jen-kea-helper` stays at whatever version it has until you press
Update helper; nothing stops working without it (Settings → Kea → SSH offers
v5, which bounds the memory Trace uses).

### Release channels

Every release since 5.32.0 ships beta first: a `-beta.N` tag is a GitHub
prerelease that only boxes set to the beta channel (Settings → System →
Updates) are offered, and the plain tag is a version-only promotion of the
newest beta. This release is the first one promoted that way. The root updater
also refuses to install a release older than the one on disk, so switching a
beta box back to stable can never downgrade it.

### Security and sign-in

- **Support bundle** — one redacted zip (versions, Health results, HA state,
  drift, configs, recent audit and alert rows, a log tail) to attach to a bug
  report; a test asserts no secret survives redaction.
- **OIDC group → subnet scope** — an SSO login can be scoped to subnets from
  its groups; blank configuration stays unrestricted, and an unmatched login
  gets no subnets unless a default says otherwise.
- **The legacy root grant** — Settings → Kea → SSH has a Remove legacy grant
  button (the grant deletes itself, refusing unless the helper's own sudoers
  file is valid) and a by-hand box with the grant and revoke commands.
  Jen never adds the grant back: handing itself root stays a manual act.
- **Two rounds of audit fixes**, each checked against the code: a subnet-scoped
  user or key can no longer reach a client's lease or reservation in a subnet
  they cannot see (including a client that moved subnets, devices Jen has never
  placed, and address-only rows), Trace and Doctor need access to all subnets,
  the API's device writes and docs page respect scope, and one authorization
  matrix test now drives every diagnostic page and API endpoint for every kind
  of caller.

### Migrate

- **Import from ISC DHCP** — upload a `dhcpd.conf` (subnets, ranges, shared
  networks, hosts, classes, pool allow/deny) through the same review → preview
  → apply wizard the Windows importer uses; every directive it cannot map is
  listed with its line number, and `dhcpd.leases` is counted, never imported.
  A deterministic fuzz and a real-file fixture harness guard the parser.
- **Dual-stack views** — the Dashboard and Devices pages show IPv4 and IPv6
  together, and the IPv6 subnet edit page is folded into the IPv4 one.

### Diagnose

- **Explain** — "why did this client get this?": subnet, reservation, matched
  classes, eligible pools, the answer address and every option with its source,
  saying plainly what it cannot evaluate.
- **Configuration Doctor** — contradictions, unused objects and risky settings
  in the live Kea config that `kea-dhcp4 -t` cannot see.
- **Timeline** — everything recorded about one client, newest first: events,
  config changes, alerts, its lease and reservation. A MAC timeline shows only
  that client's rows (a reused address never merges the previous holder's
  history), and an IP timeline is about the address and labels earlier holders.
- **Trace** — what Kea actually logged for one client, in plain English, read
  through the helper's `tail-log` (no packet capture); admin-only, all-subnets
  only, helper-only, with a 15-second bound.
- **DNS ↔ DHCP Reconcile** — every reservation and lease name checked against
  forward and reverse DNS, read-only, with a verdict per row (including
  `lookup-failed` for a resolver that could not answer and an informational
  `multiple-a`); one bounded worker pool, single-flight.
- **Packet health** — drops, parse failures and NAKs per server from Kea's own
  counters, restart-aware, with the eight extra drop reasons Kea 3.2 adds
  (names read from a real 3.2 run), a Health check and an alert pair.
- **Exhaustion forecast** — which pools run out and when, from lease history,
  on Reports, in Health, and as an optional alert.

### Operate

- **Planned maintenance** — a guided stepper for taking one HA server down
  and back; it also fixes the old "Start Maintenance" button, which named the
  wrong server.
- **Kea 3.2 readiness** — a Health group and a one-line Servers summary for
  what to change before the Control Agent goes away.
- **Recovery bundle** — one encrypted file with config, keys, content and the
  Jen database (including which migrations ran); `install.sh --restore` is a
  lifecycle: it stops Jen, snapshots what it replaces, applies, restarts, waits
  for a real 200-with-JSON health answer, and rolls back on any failure.
  `--rollback`, `--no-stop`, `--start` and `--force` are its flags.
- **Grafana dashboard** and API health endpoints (`/api/v1/health/checks`,
  `/api/v1/health/readiness`) for monitoring.
- **`no-store` and clearer cards** — every database and bundle download is
  never cached, and the Recovery card is visibly not the redacted support one.

### Plugins and API

- **`jen.plugin_api`** — the single versioned import surface for plugins (with
  an event stream: `subscribe`, `unsubscribe`, run on one bounded worker), and
  the bundled IPAM Lite 1.5.1 and Network Discovery 1.1.1 use only it.
- **API v1 writes**, behind a per-key "Allow writes" flag (off by default),
  plus `GET /api/v1/openapi.json`, servers, events and timeline endpoints.

### First hour

- **Getting started** — a checklist with a nav reminder a superadmin can
  dismiss, empty states on list pages, and an admin-guide Runbooks section.

### Tests and CI

- A Playwright suite of browser journeys (login, MFA and passkeys, subnet and
  class editing, both import wizards, HA maintenance, API keys, support bundle,
  Health, Doctor, Timeline, Trace, Reconcile, Getting started), and a weekly
  real-Kea workflow that runs Jen's client against Kea 3.0.3, 3.2.0 and 3.3.1.

## [5.32.0] - 2026-09-14

### Release channels: beta first, stable on promotion

5.31.0 needed three same-day patches, each found by the maintainer on
the box minutes after installing. That is what a beta channel is for.
From this release on, every feature release is published first as a
**pre-release** — `5.33.0-beta.1`, then `-beta.2` if something needed
fixing — and becomes the **stable** `5.33.0` only when it has been run
for real and promoted. The stable release is the last beta with
nothing but the version number changed.

**What an install chooses.** Settings → System → Updates gains a
release-channel selector (superadmin, password confirmation):
`stable`, the default, is offered only stable releases; `beta` is
offered the newest release of either kind. The choice is stored as
`[updates] channel` in `jen.config` rather than the database because
the root-privileged updater reads the INI file and never the database
— both halves of the updater now read the same key, so they can never
disagree about what to install. Switching back to stable never
downgrades: the box keeps the beta it is running until a stable
release is newer than it. A beta is the same signed tarball through
the same checksum and signature verification, the same staged install,
the same rollback; the difference is soak time, not safety.

**One version parser.** Five places used to parse a version string
independently, each assuming three plain integers; a suffixed version
would have parsed as `0.0.0` in the update check, been refused by
plugin `requires_jen` gating, and sorted wrongly on the About page.
`jen/version.py` is now the single parser for the grammar `X.Y.Z`,
`X.Y.Z-beta.N` and `X.Y.Z-rc.N`, ordered the way semver does
(`5.31.3 < 5.32.0-beta.1 < 5.32.0-rc.1 < 5.32.0`), and it carries the
channel-aware release picker, which chooses by parsed tag rather than
by list position — GitHub lists releases by creation, not by version.
The root updater cannot import the package, so it embeds a
byte-identical copy of the marked block and a test diffs the two. A
plugin that requires Jen `5.33.0` loads on `5.33.0-beta.1`: the
comparison is on the numeric version, because the beta *is* that
version, early.

**Both discovery paths list releases now.** The Updates page check and
the root updater used to ask GitHub for `/releases/latest`, which is
GitHub's own definition of "newest non-prerelease" — correct for
stable, blind to everything else. Both now fetch the release list and
filter per channel. The release workflow marks any tag with a
prerelease suffix as a GitHub pre-release and includes beta headings
in the generated release notes.

**Why this release is stable, not a beta.** An install older than
5.32.0 only ever asks for the latest stable release, so a 5.32.0 beta
would have been invisible to every box that exists. This one ships
straight to stable to bootstrap the channel; the next release is the
first to go through it.

The admin guide's "Upgrading Jen" section documents the channels and
the `[updates]` config section; `plugins/README.md` records the
`requires_jen` rule; CONTRIBUTING.md and CLAUDE.md carry the
maintainer's release flow.

## [5.31.3] - 2026-09-14

### The MFA challenge page's script didn't run at all

Reported by the maintainer on the next login after 5.31.2: on the
verification page the Passkey / Authenticator / Backup Code tabs
didn't switch, ticking *Remember this device* on the Passkey tab
never showed the "for how long" choice, and **Use passkey →** did
nothing.

One cause: the passkey code added in 5.31.0 had an unescaped
apostrophe inside a single-quoted JavaScript string (`'Follow your
browser's prompt…'`). A syntax error anywhere in a `<script>` block
means the browser runs none of it — and the tab switching and the
remember-toggle handlers, which predate passkeys, live in that same
block. The string is double-quoted now.

The suite never saw it because every test read the HTML from Python
and none executed the JavaScript. A new test renders the three MFA
pages through the app (every factor combination of the challenge
page) and hands each inline script to `node --check`; GitHub's
runners ship node, and the check skips rather than passes where it's
absent. The nonce-based CSP means Jen can't lean on the browser to
report this either — a page that fails to parse fails silently.

### A wider spread of "remember this device for"

Every tab of the challenge page — Passkey, Authenticator, Backup
Code — now offers the same choices: 24 hours, 7, 14, 30 (default),
60, 90, 120 days, or forever. The server side already accepted any
day count; only the three menus were narrow.

## [5.31.2] - 2026-09-14

### "could not start the passkey check" on the first real passkey

Reported by the maintainer minutes after 5.31.1: enrolling a passkey
worked, but **Use passkey** on the step-up page (and the Passkey tab
at login, same code) answered *could not start the passkey check —
see the Jen log*. The log showed py_webauthn's option serializer
failing on `allowCredentials`.

At enrollment the browser reports which transports the authenticator
supports — Windows Hello says `["internal"]`, a phone via QR says
`["hybrid"]`, a YubiKey `["usb", "nfc"]` — and 5.31.0 stored that list
so later `get()` calls could hand it back and let the browser pick
the right authenticator without prompting for every kind. Storing it
was right; reading it back wasn't: the list came out of the database
as plain strings, and py_webauthn requires its `AuthenticatorTransport`
enum there (it calls `.value` on each entry while building the JSON).
The test suite never hit it because every faked enrollment reported no
transports at all.

The stored list is now converted to the enum on read; unknown or
malformed entries are dropped, and an unusable list becomes "no
hint", which the browser handles by trying everything. The round-trip
test now enrolls with `["internal", "hybrid"]` and asserts the
authentication options carry them back out — the exact call that
failed.

## [5.31.1] - 2026-09-14

### The TOTP enrollment QR code was a broken image — since v4.4.5

Reported by the maintainer on the first visit to Profile → Security
after 5.31.0: the "Scan with your app" square rendered as a broken
image. Not a 5.31.0 regression — it has looked like that since the
HTTP security headers arrived in v4.4.5 (2026-08-07), and the manual
secret next to it always worked, which is presumably why nobody said
so.

The cause is the Content-Security-Policy. The QR is a `data:image/png;
base64,…` URL (so are uploaded avatars), and the policy had no
`img-src` directive of its own, so images fell through to
`default-src 'self'` — and `'self'` does not include the `data:`
scheme. Every browser blocked the image and said so only in the
console. The header now carries `img-src 'self' data:`. Only images
get the scheme: a data: image can't execute anything under this
policy, and scripts, styles and everything else keep `'self'`.

Two tests keep it that way: the header must contain exactly that
directive and no other directive may pick up `data:`, and the
rendered enrollment page must embed a real base64 PNG (the `iVBOR`
magic), so a change to the QR library shows up here rather than on
someone's screen.

## [5.31.0] - 2026-09-14

### Passkeys as a second factor

The enrollment page has said *Passkeys (Coming Soon)* and the README
has said "planned" for long enough. Passkeys — WebAuthn / FIDO2:
Windows Hello, Touch ID and iCloud Keychain, Android, password
managers such as 1Password, Bitwarden and Keeper, and hardware keys
such as a YubiKey — now sit beside TOTP as a second factor behind the
password. Not passwordless login; the password stays the first factor
and that is a deliberate scope line, not a gap.

**What a user sees.** Profile → Security gains an **Add a Passkey**
card: name it, follow the browser's prompt, done. A passkey can be the
first factor (forced enrollment accepts one exactly like an
authenticator app, and issues backup codes the same way) or an
addition beside TOTP. The login verification page opens on a
**Passkey** tab when one is enrolled, with Authenticator and Backup
Code still there; "remember this device" works for all three.
Step-up confirmations accept a passkey in place of a code. Removing
the last factor is refused while MFA is required, and both admin
"Reset MFA" routes clear passkeys with everything else.

**What is under it.** `jen/services/passkeys.py` on py_webauthn 3.x.
The relying-party id and origin are derived from the request Jen is
serving — the hostname users type, without the port; the scheme the
trusted-proxy middleware already corrected — pinned into a single-use
session state with a five-minute expiry when the challenge is issued,
and verified against on the response. The state is popped before
verification, so a failed attempt can't be replayed. Only the public
key, credential id, signature counter and name are stored (migration
24 adds nullable `transports` and `aaguid` to the table the v4.2.0
baseline already had); a counter that doesn't advance is refused as a
cloned authenticator. Failed assertions count toward the existing
10-attempt MFA lockout. Every `<script>` is nonce'd as the CSP
requires; the page feature-detects WebAuthn and a secure context and
says plainly when plain http is the reason nothing happens.

**What an operator must know.** A passkey is bound to the address
users type — rename or re-address Jen and every passkey has to be
enrolled again. Browsers only create passkeys on https (or
localhost). Both are in the admin guide's new "Passkeys" subsection
and a troubleshooting entry.

Housekeeping folded in: the two duplicated "second factor verified"
blocks on `/mfa/verify` became one helper shared with the passkey
path (the trusted-device cookie is set in one place now — the
source-scanning test that counted four `set_cookie` calls counts two),
and `mfa.user_factors()` reports TOTP and passkeys separately so a
page only offers what the user actually has.

## [5.30.0] - 2026-09-13

The plugin release. IPAM Lite v1.5.0 and Network Discovery v1.1.0 both
draw on things Jen already knows — the gateway and DNS servers, the
DHCP pools, the devices table, the Kea and Jen hosts' own addresses —
and on an OS package (nmap) that only root can install. Rather than
each plugin re-deriving that, this release gives plugins three small,
deliberate hooks, and ships a guard Jen's own exports needed too.
Nothing here changes behavior on an install that has no plugin asking
for it; the plugins that do require this version.

### Plugins can declare the OS packages they need — and Jen installs them

A manifest may list `"os_packages": ["nmap"]`. Settings → Plugins then
shows *needs on the Jen host: nmap* with an **Install** button on a
systemd host, or the `apt install` command anywhere else. The web
process never runs `apt`: the button writes an empty `<id>.deps`
marker and triggers the same zero-parameter root-run service that
installs plugins (v5.27.0); that script re-derives the package list
from the registry it fetches itself, refuses anything outside a
built-in allowlist (`nmap`, today — the allowlist is the control,
exactly like the Kea helper's op table) or not shaped like a Debian
package name, and reports back through the same result file the
install flow uses. The sudoers grant is unchanged. Docker keeps the
command.

### Plugins can schedule work without owning a thread

`create_app()` must not start background work — so a plugin that
wants "scan this subnet every N hours" had no honest way to do it.
`jen.services.background.register_periodic(plugin_id, name, fn,
every_minutes)` registers a callable at `register(app)` time; the one
periodic loop Jen starts (only in the real entrypoint, never in the
factory or the test suite) runs each job on its interval in its own
thread, records a failure on the job instead of propagating it, and
skips a run that's still going rather than stacking another.

### One call for everything Jen knows about a subnet

`jen.services.subnet_context.subnet_context(subnet_id)` returns the
gateway(s) and DNS servers from the effective DHCP options (global →
shared-network → subnet), the pools, network and broadcast, the Kea
servers' and the Jen host's own addresses inside the subnet, the
subnet's notes, and an `infrastructure` map from address to what it
is — behind one 30-second-cached `config-get`. IPAM Lite uses it to
stop calling the gateway "available"; Network Discovery uses it to
stop calling the gateway "rogue".

### CSV exports can't smuggle a formula

A spreadsheet opens a CSV cell that starts with `=`, `+`, `-` or `@`
as a formula, and every export cell Jen writes is operator- or
device-supplied text — a DHCP hostname of `=HYPERLINK(...)` would
execute on the operator's machine when they opened the file. The
reservation export (both variants) now quotes such cells, through a
small shared helper both plugins' exports use as well.

`plugins/README.md` documents all three hooks; `docs/ARCHITECTURE.md`
§3.10 records the dependency path's trust boundary.

### The plugins themselves: IPAM Lite v1.5.0, Network Discovery v1.1.0

The registry pins both new releases and the bundled copies under
`plugins/` are resynced byte-for-byte to the tagged zips (the
lockstep test from v5.28.2 keeps it that way). Each plugin's own
CHANGELOG has the detail; the short version:

- **IPAM Lite v1.5.0** — the gateway, DNS servers, Kea and Jen hosts
  and network/broadcast show as *infrastructure* instead of
  *available*; a static or planned address that a DHCP client
  currently holds is a *conflict*; the address list collapses long
  runs of available space and offers "next free" (in or out of the
  pools); every row shows Jen's device name and vendor; a range of
  addresses can be designated at once; per-address history; a Netbox
  CSV export; unmanaged subnets take an optional gateway. Migrations
  14–15.
- **Network Discovery v1.1.0** — a found host is no longer "in Kea or
  rogue": it is a lease, a reservation (this subnet's or a global
  one), infrastructure, an IPAM entry, a device Jen has seen, one you
  marked known, or — only then — unknown. The gateway stops being
  reported as rogue. Vendor from the OUI table, since-last-scan
  changes, scheduled scans, an **Install nmap** button through the
  new dependency path, MAC-keyed alerts so an IP hop doesn't re-alert,
  subnets above a /20 refused with a reason and the failure reason
  stored. Migrations 3–9.

Both require this version, so an install on 5.29.x keeps the
previously pinned 1.4.6 / 1.0.7 until it upgrades.

## [5.29.3] - 2026-09-13

### Fix: "Set up direct socket" probed before the daemon was listening

The maintainer's first https setup did everything right on the Kea
side — CA created, certificates pushed, `kea-dhcp4.conf` updated,
daemon restarted — and then reported *"didn't answer a version-get
(Connection refused)"*. `systemctl restart` returns as soon as the
process is up, but kea-dhcp4 opens its HTTP listener *last*, after
parsing the config and connecting to the lease database — a few
seconds with MySQL — and Jen probed exactly once, immediately. The
probe after a restart is now retried for about fifteen seconds (eight
attempts, two seconds apart, stopping at the first answer), in the
setup flow and in Rotate Kea CA alike; a socket that genuinely never
answers says so with the attempt count. As before, a failed probe
changes nothing in Jen and re-running the form only re-probes.

And for the state that leaves behind — Jen still pointed at the
Control Agent, a certificate already issued for the daemon — the
**Probe** button now also tries the https socket Jen set up (the bind
address from the certificate it issued, the conventional port, Jen's
CA and client certificate) and says either that it answers as the
daemon, so re-running the form will switch Jen over, or that it
doesn't, with the reason and the `journalctl` command to look at on
the host.

## [5.29.2] - 2026-09-13

### Fix: "Update helper" answered "v3 is already installed"

v5.29.1 put the **Update helper** button back in front of a v3 host,
but pressing it came back with *"jen-kea-helper v3 is already
installed"*: `install_helper()` still decided "already" against the
same want version (2) the button used to be gated on. It now targets
the `HELPER_VERSION` declared by the helper file it is about to copy —
the only honest "what will the host report afterward" number — for
the already-installed short-circuit, the manual-copy hint, and the
post-copy re-check alike. A v3 host on a v4 install now upgrades; a
v4 host still gets "already installed". Second same-day patch for the
same gate; the test now covers the exact case.

## [5.29.1] - 2026-09-13

### Fix: no way to update the host helper to v4 from the UI

v5.29.0's https socket option needs the v4 host helper and says so —
but the **Update helper** button in Settings → Kea → SSH only appeared
for a host below `JEN_HELPER_WANT_VERSION`, which is still 2 (the
v5.23.0 decision not to nag every operator about a helper version only
an optional feature needs). A host on v3 therefore showed a green
`v3`, no button, and an https option that pointed at a button that
wasn't there — the maintainer hit exactly this on the first try. The
table now offers **Update helper** whenever a host is below the helper
version this install ships (a new `JEN_HELPER_SHIPPED_VERSION`, pinned
to the file by a test), with a neutral *"v4 available (needed for
https sockets)"* note; the amber "upgrade available" nag is unchanged
and still keyed to the want version. No change on the Kea host.

## [5.29.0] - 2026-09-13

One of Jen's goals from the start has been that an operator should
have to edit as few `.conf` files as possible — fill in the options,
let the app fix the files. The one place that promise was still broken
was the move off Kea's Control Agent: ISC deprecated it in 3.0 and
removes it in 3.2, and switching to per-daemon control sockets meant
hand-editing `control-sockets` in three config files, restarting three
daemons, and — as the maintainer found on 2026-09-13 — a Probe
recommendation that said *what* to add but not *where*. This release
makes Jen do it, and gives the http-vs-https choice a real answer
instead of a warning.

### Jen sets up direct control sockets itself

Settings → Kea gains a **Set up direct socket** button for each daemon
on each server — kea-dhcp4 on the Control Plane card, kea-dhcp6 on the
Kea6 card, kea-dhcp-ddns on the D2 card, and each additional server's
own row. The form needs almost nothing (a bind address that defaults to
the server's SSH host, a port that defaults to 8004/8006/53001, the
credentials Jen already uses), and Jen does the rest on that one
server: adds the entry to the daemon's `control-sockets` (the `unix`
entry stays), validates with `-t`, writes, restarts, then **probes the
new socket** — a `version-get` and then a `config-get` that must answer
*as that daemon* — and only then writes its own settings: the URL,
`connection_mode = direct` for kea-dhcp4, and for https the trust
anchor and client certificate. A failed probe changes nothing in Jen
and says exactly what didn't answer; running the form again just
re-probes. The Control Agent answering on the same host, `0.0.0.0`, a
hostname where an IP is needed, the agent's own port, and a Kea older
than 2.7.2 are all refused before anything is touched. The whole
change goes through the same multi-server change-set machinery every
subnet edit uses (v5.28.0), so a `-t` failure reverts cleanly. A
**Switch back** button per daemon reverses it: the entry is removed,
the daemon restarted, the remembered Control Agent URL restored, and
Jen returns to `ca` mode once no server is still on its own socket.

The Probe recommendation the maintainer hit ("add an http control
socket … conventionally :8004" — but where?) now names the file and
the key — an `http` entry in the `control-sockets` list of
`/etc/kea/kea-dhcp4.conf`, keeping the unix entry — and points at the
button; the Dashboard's "answered as the Control Agent" error does the
same.

### https with a Jen-managed private CA — mutual TLS, not the appearance of it

The security question behind "http vs https" for the Kea link is not
encryption alone: a control socket that accepts any client holding the
basic-auth password is exactly as strong as that password crossing the
wire, and ISC's own guidance is that over `http` it crosses in the
clear. Choosing **https** in the new form makes Jen a certificate
authority for that link. A private CA is created on the Jen host the
first time it's needed (`/etc/jen/ssl/kea-ca.crt` / `.key`, EC P-256,
10 years); a 5-year server certificate is issued per daemon (SAN = the
bind address and the SSH host) and pushed to
`/etc/kea/tls/<service>/{ca.crt,server.crt,server.key}` on the Kea host
through a new host-helper op, `install-tls` (helper protocol **v4** —
the op writes exactly those three basenames under that fixed
directory, owned `root:<daemon group>` with the key `0640`, refuses
symlinks and anything not PEM-shaped, and has deliberately no
legacy-path equivalent: certificate keys never travel in a generated
root script); Jen's own client certificate goes to
`/etc/jen/ssl/jen-kea-client.pem` / `.key`; and the socket is written
with `cert-required: true`, so the daemon accepts *only* Jen. The
material is pushed before the config that references it is applied,
and the apply names the three files, so a missing one is a `tlsmissing`
refusal rather than a daemon restarted into a config it can't load.
One CA serves every server. Health Center gains a **Kea mTLS
certificates** check (warn at 90 days, fail at 14 or expired, and fail
outright if Jen's client certificate isn't signed by the current CA),
and the Control Plane card shows the CA, its expiry, and every
certificate issued, with a **Rotate Kea CA** button: superadmin, asks
for your password again, and all-or-nothing — the new CA and client
certificate are staged beside the live ones, every server is pushed,
restarted and probed with the staged material, and only when all of
them answer is the new CA adopted; a failure part-way re-issues the
already-pushed servers from the still-current CA. The https option
needs the v4 helper on that host (the SSH card's Update helper) and
says so; http works with any helper version. An operator who already
runs their own CA keeps it — Jen refuses to overwrite a CA bundle that
isn't its own, and the by-hand https setup is unchanged.

Why a private CA rather than Let's Encrypt, and the tradeoff of the CA
key living on the Jen host (readable by the service user that already
holds the SSH key pushing root-level config to every Kea host — no new
capability, only persistence, which Rotate revokes), are recorded in
`docs/ARCHITECTURE.md` §3.12.

### Under the hood

The control-socket entry the author-from-blank flow has written since
v5.10.2 is now built by one shared function, `build_control_socket()`,
used by both that flow and the new `set_control_socket()` /
`remove_control_socket()` config mutations — one shape, key order
included, verified byte-identical against the pre-refactor output. A
singular pre-2.7.2 `control-socket` map is converted to the list form
in place (same position in the daemon block; the unix entry kept
verbatim), and a Control Agent's own `control-sockets` *map* is refused
so the wrong daemon's file can never be edited as a list.
`kea_changeset.apply_change()` accepts `tls_paths` and passes them to
both the preflight and the commit. The atomic tmp+replace PEM writer
the SSL upload used moved to `jen/services/certs.py` so the CA shares
it. New tests: `test_settings_direct_socket.py` (the http flow, every
refusal, switch-back, the https flow's ordering and material,
Rotate's staging/promotion/rollback, the page's per-server gating),
`test_kea_tls.py`, `test_kea_helper.py::TestInstallTls`,
`test_kea_host.py::TestInstallTls`, and the Health check's bands.

## [5.28.2] - 2026-09-13

Plugin cleanup, prompted by finally bringing the two plugin repos
(`jen-plugin-ipam`, `jen-plugin-network-discovery`) back in sync with
Jen. Both had drifted from the copies bundled here for a year in both
directions; reviewing them turned up real bugs on both sides.

### Plugin migrations were MariaDB-only

A plugin's `db_migrations` are plain SQL strings, and the only way to
write an idempotent `ALTER TABLE` in plain SQL was MariaDB's
`ADD COLUMN IF NOT EXISTS` / `DROP INDEX IF EXISTS` — which MySQL 8
does not have. The IPAM plugin used those forms for every schema
change since its v1.3.0, so on a Jen running against MySQL its first
`ALTER` was a syntax error and (since v5.28.1 gates activation on
migrations) the plugin never enabled. Jen supports both databases;
the shipped plugin only ever worked on one, and nothing noticed
because the bundled copy CI tests was the older v1.2.3, which had no
`ALTER`s yet.

`run_plugin_migrations()` now treats three specific errors — duplicate
column (1060), duplicate key name (1061), can't `DROP` because it
doesn't exist (1091) — as "the schema is already where this migration
puts it": it records the migration as applied and continues. That
gives plain, portable `ALTER`s the same safety the tracking table
already gave `CREATE TABLE IF NOT EXISTS` — a re-run, or a fresh
database that never had the index a migration drops, is not a
failure — while a genuinely wrong statement (syntax error, unknown
table or column) still fails exactly as before. IPAM v1.4.4 relies on
this and requires Jen 5.28.2; its manifest is now plain DDL in the
explicit `{version, description, sql}` form, with versions 1–13
mapping one-to-one onto the old positions so an existing install runs
nothing new.

### Bundled plugin copies resynced, and kept in sync by CI

The copies under `plugins/` are what a fresh install sees before the
registry is ever fetched, and what CI tests against. Bundled IPAM was
v1.2.3 (registry pinned v1.4.1); bundled Network Discovery still had
a post-scan prune whose `LIMIT` inside an `IN` subquery MySQL and
MariaDB both reject — so every scan that found hosts was recorded as
`error` — a bug the repo copy fixed today in v1.0.2. Both bundled
trees are now byte-identical to the tagged releases the registry pins
(IPAM v1.4.6, Network Discovery v1.0.7 — both repos also adopted Jen's
own ruff configuration and pinned ruff version, so a resync can never
fail Jen's lint), the never-used bundled
`plugin.zip` files and the pre-v5.13.0 `.enabled` marker are gone, and
a new test fails CI if a registry re-pin ever lands without a resync
(or vice versa): bundled manifest version, description, `requires_jen`,
`db_migrations` and nav must equal the registry entry's. Each plugin
repo also gained its own CI (`tools/verify.py`) that rejects a
release whose `plugin.zip` isn't a byte-for-byte rebuild of the tree,
any inline event handler or un-nonce'd `<script>` (both dead under
Jen's CSP since v5.22.0), and a manifest version that doesn't match
the top changelog entry.

Highlights of what the plugin releases themselves fixed, for anyone
updating them from Settings → Plugins: IPAM's unmanaged subnets now
honor Jen's subnet restrictions (a subnet-restricted viewer could
previously read and edit all of them); Network Discovery now reads the
kernel neighbor table after its unprivileged nmap sweep, so every
live host on an attached subnet is found with its MAC and the Kea
cross-reference works by MAC rather than IP alone, alerts fire only
for unknowns the previous scan hadn't seen, and a scan orphaned by a
Jen restart no longer shows "Scanning…" forever.

## [5.28.1] - 2026-09-13

Review follow-ups: a maintainer-reported dashboard bug plus ChatGPT's
independent review of v5.28.0, all confirmed against the code before
being fixed.

### A rollback failure message that read backwards

`kea_changeset.py`'s multi-server rollback, when a revert itself
failed, reported the affected server as simply "revert failed" — with
no indication of which config that server was actually left on. Read
naively, that phrasing suggests the server is back on its old config
and something separate went wrong; the truth is the opposite: a
"failed" revert means the server's own revert call didn't go through,
so it **still has the NEW config** — the one the whole change set was
being rolled back away from. An operator following the old message's
apparent meaning would restore the wrong servers. The message now
names three groups explicitly: which servers still have the new
config (the ones whose own revert failed), which were successfully
rolled back, and which were never touched at all (the one whose
original commit failed first and triggered the revert). A revert that
succeeds but whose own service restart then fails is now its own
warning line too, rather than folding into either "success" or
"failure."

### Two fail-closed gaps in the write path

A v1-helper or legacy-engine host's optimistic-concurrency check —
Jen's own best-effort re-read-and-compare, used where a v2 helper's
atomic `expect_sha256` guard isn't available — used to let a write
proceed when the re-read itself failed (host unreachable, SSH error),
on the reasoning that a transport failure isn't evidence of a real
conflict. In practice, the one host Jen couldn't verify was exactly
the one it wrote to regardless: an unreachable host now refuses the
write outright. Separately, a v1/legacy `apply_config()` success used
to return no `sha256` at all; `kea_changeset`'s own rollback stores
that value to guard its *later* revert call, so with nothing to store
that later write was completely unguarded. It now backfills the same
canonical sentinel a read would produce, computed from what was just
written.

### Restart failures no longer look like success

A restart failure in a multi-server change used to append a line
reading "✅ … restart Kea manually" — a checkmark next to a problem —
while the change set's own `status` stayed `"ok"`, identical to a
clean run. It's now a warning line with no checkmark ("… did NOT
restart"), and `restart_failed` is its own status distinct from `ok`,
even though it's just as safe for Jen's own bookkeeping (the config
did apply). Nine call sites across `routes/subnets.py` that used to
compare a bare status string now check the full result and append a
"restart failed on …" suffix to their own audit detail.

### Plugin lifecycle: retry-safe, restore instead of discard, and migrations that actually gate

Three related gaps in the plugin request/install path, all found by
tracing what a crash or exception at each specific point would lose:

- `consume_plugin_results()` used to delete a root-run result file
  *before* applying it — a crash or exception in between lost the only
  authoritative record of what the privileged side actually did. It
  now applies first and deletes only once that succeeds, retrying on
  the next call if it doesn't (safe, since every state change it makes
  is idempotent).
- `jen-update-root.py`'s startup sweep for stale `.staging-`/`.old-`
  plugin directories (v5.28.0) had the same shape of gap one step
  earlier: a crash in the exact window between the crash-safe swap's
  two renames — live moved aside to `.old-<ts>`, staging not yet moved
  into place — left no live directory at all, and the old sweep simply
  deleted the `.old-<ts>` right along with the never-verified-complete
  staging copy, discarding the one intact copy that existed. It now
  restores the newest `.old-<ts>` back to live when that happens,
  rather than just deleting it.
- A plugin's own database migrations now actually gate whether it
  activates. Through v5.28.0, a failing migration only ever logged
  loudly (the v4.4.19 fix) or, on the root-owned install path, was
  reported back but the plugin was enabled anyway. A fresh install
  (in-process or root-owned) whose migration fails is now left
  disabled with a red "migration failed — not enabled" chip on the
  Plugins page; on Jen restart, a plugin whose migration fails is
  skipped entirely **unless this exact version already migrated
  cleanly once before** — the original v4.4.19 case (a manifest-format
  or unrelated-table quirk on an already-working install), which still
  loads exactly as it always has.

### The Windows DHCP import wizard's plan gains an explicit state

The import wizard's in-memory plan now tracks which step it's actually
at (uploaded → previewed → config-applied-but-restart-failed →
complete) instead of inferring it from which fields happen to be set.
Apply refuses unless the plan is genuinely in "previewed" — catching
both a call made too early and a second Apply after the config already
went live — and the reservation-retry route (for a restart failure)
refuses unless Apply's own restart genuinely failed, re-reading the
primary's live config and comparing it against what was actually
applied before adding anything. The retry window is now a fresh 30
minutes from the moment the restart failed, not the original upload,
and the result page is explicit that re-importing the export is *not*
a way to recover a missed window — the importer skips any scope whose
CIDR already exists in Kea before it ever reaches that scope's
reservations, so a second import would add none of them back.

### A dashboard bug reported by a maintainer, traced to direct-mode identity

A maintainer reported the dashboard rendering blank in `direct` mode.
Traced live against a real host: `connection_mode = direct` was set,
but only the daemon's `unix` control socket had ever been configured —
`api_url` was still reaching the Control Agent on `:8000`. Direct mode
sends no `service` field, so the Control Agent answered `version-get`
identically to a real per-daemon socket (same version string, hence
"Connected"), but `config-get` came back as the Control Agent's own
config with no `Dhcp4` key — every page reading live Kea data went
quietly blank with no error anywhere. Three fixes: `kea_command()` now
treats a direct-mode `config-get` that answers as the wrong daemon as
an error naming which daemon actually answered; the Kea probe
identifies the same mismatch before recommending direct mode as
"working" (a warning below Kea 3.2, where the Control Agent is still
usable while the sockets get added; a hard error at 3.2+, where it's
removed outright); and the Dashboard and Subnets pages both show a
plain banner instead of silently leaving gateway/DNS/pool fields
blank.

## [5.28.0] - 2026-09-13

Audit rollup 3 — the stabilization pass before a feature freeze. Source:
ChatGPT's independent review of v5.27.0 plus one finding of our own that
turned out to be the most serious item here.

### A root-owned request writing its own result file, as root, by path

`jen-update-root.py`'s plugin-request processor (v5.27.0) wrote its
`<id>.result` file as root into `/var/lib/jen/plugin-requests/` — a
directory `www-data` owns. A compromised web process could pre-create
that result path as a symlink to anywhere on the box, or replace the
whole requests directory with one, and have root follow it on the next
plugin install/remove — truncating or overwriting an arbitrary file.
Fixed with `os.lstat`/`stat.S_ISDIR`/`stat.S_ISREG` checks before
trusting any path in that directory, and `O_CREAT | O_EXCL | O_NOFOLLOW`
for the result write itself, so root never follows a symlink planted
there. A directory named like a marker is left alone rather than
processed or deleted; a symlinked marker is unlinked, never followed.

### Plugin lifecycle: "queued" no longer means "done"

Installing or removing a plugin used to record the database row, set
`restart_pending`, and audit the action the moment the request was
*queued* — before the root-privileged service had actually run it. A
request that then failed root-side still looked like a success
everywhere except a result file nobody read, and — worse — a plugin
installed through the v5.27.0 root path could never actually be
enabled, because `_plugin_dir()` never looked in the root-owned
directory `enable_plugin()` needed to find it in. Both are fixed:
`consume_plugin_results()` is now the only thing that applies install/
remove state, called from both the page render and the status poller,
and only once a `.result` file (renamed `<id>.<action>.result`, so
install and remove can't collide) confirms the root side finished. The
plugin-install trigger's own failure is now checked and surfaced
("Could not start the plugin install service — run `sudo ./install.sh`
to repair jen-sudoers and jen-plugin-install.service") instead of
silently assumed to have worked. A plugin's own `requires_jen` version
requirement is now enforced on the root side too, and the plugin
directory swap during an install is crash-safe (rename-old-aside,
rename-staging-in, delete-old — never delete-then-create), with a
startup sweep for `.staging-`/`.old-` leftovers from an earlier crash.

### The legacy Kea-host engine trusted stdout, not the exit code

A host still on the pre-5.11.0 `sudo python3` fallback determined
success or failure by pattern-matching the remote script's stdout — and
`service_action`'s restart path appended an unconditional trailing
token after `cmd1 || cmd2`, so it printed "done" whether or not systemd
actually restarted Kea. Every legacy call site now reads the real SSH
exit status (read after stdout/stderr, since `paramiko` blocks on it
until the channel closes) and trusts stdout only when that status is 0.
Separately, a v1/legacy host's optimistic-concurrency check ran, when
it ran at all, **after** the write had already gone out — a stale-config
guard that closed the barn door after the horse left. Every caller now
goes through one pre-write `_jen_side_conflict()` check that compares a
canonical-hash sentinel before anything is sent to the helper.

### Multi-server config pushes are now all-or-nothing

Every route that edits a subnet, shared network, DHCP option, client
class, or DDNS/D2 setting used to push to each SSH-configured Kea
server independently — read, mutate, apply, restart, one server at a
time, with no idea whether an earlier server in the same request had
already committed. A validation failure or concurrency conflict on
server B left server A's write in place, sometimes with Jen's own
`SUBNET_MAP` recording a change that didn't actually land everywhere.
`jen/services/kea_changeset.py` is now the one place this logic lives:
every target is preflighted (`kea-dhcp4 -t`) before the first real
write, targets are committed in order, and if one fails, every
already-committed target is reverted back to what it was — a revert
that itself fails is reported as "🛑 ROLLBACK FAILED" rather than
hidden. A restart failure is reported per-server and never reverts an
already-valid config. The Windows DHCP import wizard's Apply step now
reuses this same discipline in miniature: it pushes exactly the config
Preview already tested, and refuses if the live config moved since or
Preview never actually passed.

### The Windows DHCP importer, against a real export

The v5.24.0 importer was validated only against a hand-authored fixture
built from Microsoft's documented export shape — every field as an XML
*attribute*. A real `Export-DhcpServer` file puts every field in a
*child element* instead, so the shipped parser read nothing from one:
zero scopes, every reservation skipped, an empty preview, and a 500 on
the review page. A maintainer-supplied real export (sanitized into
`tests/fixtures/windows-dhcp-export-real.xml`) exposed all of this, plus
several real-world shapes the synthetic fixture never exercised:
reservation `Type="Both"` (Windows' own default, "DHCP and BOOTP" — Kea
only speaks DHCP, so it's just a reservation) was being silently
skipped; a reservation's own per-reservation DNS-server override wasn't
read at all; options 51/58/59 (lease/renewal/rebind timers) were being
written as plain `option-data` instead of the subnet's actual lease
timers; option 81 (client FQDN flags) isn't option-data at all — it's
DDNS behavior; and a vendor/user-class-scoped option value needs a Kea
client class, not a plain value. All fixed, plus a broken/incomplete
scope (a missing required field) is now dropped with a warning instead
of reaching the pool math and raising `AddressValueError`, and the
review page catches any per-scope mapping exception instead of ever
500ing. Validated end to end against the real file: two scopes, 57
reservations (53 importable), per-reservation options. Exclusions,
superscopes, policies, and options 121/249 aren't present in the real
export we have, so those paths are still exercised only by the
synthetic fixture — read the preview diff before you apply.

### OIDC step-up, proper HTTP error pages, and DDNS IPv6 addresses

An OIDC-managed account has no usable local password — `find_or_create_user`
sets one to a discarded random value — so a route requiring a "recent"
login (MFA management, an unmasked config-history download) used to
send that account into a password form it could never fill in. It now
goes through a fresh sign-on round trip with the identity provider
instead (`prompt=login`, so the IdP can't silently re-assert an
existing session), confirming the same identity is still behind the
keyboard without creating a new session or re-running role mapping.

Separately, every `abort()`-raised HTTP error (400, 401, 403, 405, ...)
used to be caught by the same catch-all handler as an unhandled
exception, always rendering the generic 500 page regardless of the
real status — a 405 read as "Internal Server Error" and lost its
`Allow` header, a 401 lost `WWW-Authenticate`. A dedicated handler now
keeps the real status and headers for everything except a genuine 5xx.

And the D2 domain-server form now accepts a bracketed IPv6 address
(`[2001:db8::53]:53`) — a bare one was never parseable safely, since a
real IPv6 address can itself end in a colon plus digits, making a
trailing ":port" ambiguous without brackets. The DDNS naming form's
server address/port are now validated before being pushed anywhere; a
non-numeric port used to reach a bare `int()` and 500.

### What this release does not do

The external `jen-plugin-ipam`/`jen-plugin-network-discovery` registry
plugins still carry the Q18-era inline-handler CSP limitation — that
depends on those repositories' own next release, tracked separately.
The Windows importer's real-export validation covers what a real
export actually contains; exclusions, superscopes, policies, and
options 121/249 remain validated only against a hand-authored fixture,
not genuine `Export-DhcpServer` output.

## [5.27.0] - 2026-09-13

Root-owned plugin installs: a registry-installed plugin's files are no
longer writable by the running Jen process, closing the one remaining
persistence foothold a compromised web process would otherwise have.

### Root-owned plugin installs

Through v5.26.x, a registry-installed plugin was downloaded, checksum-
verified, and extracted by Jen itself, landing in `/var/lib/jen/plugins/<id>`
— a directory the running `www-data` process also imports code from on
every restart. A bundled plugin (`ipam`, `network-discovery`) was
already root-owned and read-only as part of the versioned release tree
(v5.14.0); a registry-installed one was not. A `www-data` process that
could get a malicious file into that directory by any means short of a
full root compromise — a bug elsewhere, a vulnerable dependency — had a
way to plant code Jen would load and re-execute indefinitely across
restarts.

`install_plugin()` / `uninstall_plugin()` (`jen/services/plugins.py`)
now use the same request/execute split the self-updater has used since
v5.2.6: on a real systemd host, they write an empty install/remove
marker and trigger a new `jen-plugin-install.service` unit — a second,
zero-argument-beyond-one-fixed-flag root `oneshot` running the same
already-hardened `jen-update-root.py`. That script re-derives the
plugin's tag-pinned download URL and checksum from `plugins/registry.json`
fresh, as root, the same verification `install_plugin()` always did,
and lands the verified files at `/opt/jen/plugins-installed/<id>`,
`root:root`, read-and-execute only for `www-data`. Nothing the web
process reads or writes reaches the privileged step as trusted input —
not even the registry entry it fetched moments earlier. Docker and dev
checkouts have no systemd unit to trigger this with and keep installing
plugins in-process, unchanged.

`discover_plugins()` gained a third scan tier for this between the
bundled tree and the legacy writable one; a plugin can exist in more
than one at once during the transition, and whichever was scanned last
wins, so an existing writable install keeps working exactly as before
until it's reinstalled. Settings → Plugins now marks each installed
plugin root-owned or "writable — reinstall to harden," with a one-click
Reinstall button that requests the move; the page polls a new
`GET /settings/plugins/install-status/<id>` route to show the result.
No enable/disable/uninstall workflow changed, and a plugin's own
database tables are never touched by any of this, matching the
existing "uninstall preserves data" behavior.

## [5.26.0] - 2026-09-12

Signed releases: from this version on, every Jen release is
cryptographically signed, and the in-app updater refuses to install
anything it can't verify.

### Signed release manifests

Through v5.25.x, `jen-update-root.py` (the root-owned self-updater)
verified a downloaded release by checksum alone — real protection
against a corrupted download, but not against a forged one. Anyone who
could publish an arbitrary `SHA256SUMS`/tarball pair to this
repository's releases — a compromised PAT, a hijacked Actions run —
could get every Jen instance's auto-updater to install it, since
nothing tied the checksum file back to a human decision to cut a
release.

`release.yml` now signs `SHA256SUMS` with `ssh-keygen -Y sign`
(ed25519) and publishes `SHA256SUMS.sig` alongside it. The private key
exists only as this repository's `RELEASE_SIGNING_KEY` GitHub Actions
secret — generated for this, never written anywhere else.
`jen-update-root.py` gains `verify_release_signature()`, checked
against `RELEASE_SIGNERS` (the public half, embedded as a permanent
trust root) before the — potentially large — release tarball is even
downloaded, let alone installed. No new dependency: `openssh-client`
is already a baseline assumption for every OS this project targets,
the same as the SSH-based config push it already relies on. A release
with a missing or invalid signature is refused outright, exactly like
a missing or mismatched checksum already was — there's no "signing
becomes mandatory later" transition window; v5.26.0 is both the first
release whose updater can verify a signature and the first one that
ships with one.

## [5.25.0] - 2026-09-12

Single sign-on: **Settings → Access & Security → Single Sign-On** lets
users log in through an OpenID Connect identity provider — Authentik,
Keycloak, Entra ID, Okta, or anything else that speaks the protocol —
with a role mapped from a claim, re-evaluated on every login. Local
accounts keep working exactly as before; this is an additional login
path, not a replacement. Also folded into this release: every table
that names a user by id now has a real foreign key, so deleting a user
can no longer leave orphaned rows behind.

### Single sign-on (OIDC)

A new `[oidc]` config section (optional, fully backward-compatible —
every field defaults to off) and migration 22
(`users.auth_provider`/`external_id`, unique on the pair) back the
whole feature. `jen/services/oidc.py` handles the parts that matter
most for correctness: `map_role()` picks the highest of
superadmin/admin/viewer among the groups a token's role claim actually
carries, and `find_or_create_user()` implements the linking rule this
was built around from the start — a repeat login is matched **only**
on the IdP's own `sub` claim, never on username or email, since both
of those can be reassigned or reused at an IdP in ways `sub` by
definition never is. A first login for a new `sub` creates a local
user row with a random, immediately-discarded password (never usable
for local login) and the mapped role; a username collision with an
existing local account is refused outright rather than guessed around
with an auto-suffix. `establish_session()` — the `login_user()` +
session-cache block that used to live only inside the local password
login route — is now shared code, so the SSO callback and the
password form can never drift apart on what "signed in" actually
means for session state.

The login page grows a **Sign in with SSO** button when configured
(hidden if a config typo left the client unregistered, rather than
linking to a dead route), and can hide the local password form
entirely — `/login?local=1` is always available regardless, as a
break-glass path if the identity provider is ever unreachable. A local
login attempt against an SSO-linked username is refused with the
exact same generic "invalid username or password" message a wrong
password gets, checked *before* the password comparison even runs, so
the login form itself can't be used to enumerate which accounts are
locally-managed. MFA is entirely the identity provider's problem for
these accounts: the callback never sets Jen's own MFA-pending state,
and the enrollment page says so instead of offering to add a factor
Jen would never actually check.

The Users page shows a badge on a linked account, disables its role
selector (the role is recomputed from the IdP on every login — a
manually-set one would just be overwritten anyway) and hides password
reset, and gains a superadmin-only **Link to SSO** action for
converting an existing local account by hand once its external ID has
been confirmed out of band. New admin-guide "Single sign-on (OIDC)"
section with Authentik/Keycloak/Entra ID setup notes (including Entra
ID's group-claims-as-GUIDs default) and the linking rules in full.

### Database foreign keys

Migration 23, folded in from an older backlog item: `mfa_methods`,
`mfa_backup_codes`, `mfa_trusted_devices`, `mfa_attempts`,
`webauthn_credentials`, `saved_searches`, and `dashboard_prefs` all
get a real `FOREIGN KEY ... ON DELETE CASCADE` to `users.id` —
checking the actual `delete_user` route first showed it runs no
manual per-table cleanup today, so this is the first thing that
actually enforces referential integrity here, not a belt-and-braces
addition to something already there. `api_keys.created_by` becomes
nullable with `ON DELETE SET NULL` instead, since an API key a
since-deleted user created should keep working, just with no
attributable creator. Any pre-existing orphan row is deleted before
its table's constraint is added (an orphan would otherwise make the
`ALTER TABLE` fail outright), and the whole migration is idempotent —
a fresh install and an upgraded one land in the same place.

## [5.24.0] - 2026-09-12

A guided path off Windows DHCP: **Subnets → Import from Windows DHCP**
(superadmin only) takes the XML `Export-DhcpServer` produces and builds
the Kea config it implies — scopes, pools, options, reservations, shared
networks, and a best-effort translation of the Windows policy engine
into Kea client classes — then shows you exactly what it would change
before it changes anything. No migration; this is a new wizard, not a
new config format.

### What it reads and how it maps

`jen/services/win_dhcp_import.py` parses the export with `defusedxml`
(a hand-authored `Export-DhcpServer` file is untrusted input the moment
it comes from someone else's DC, and `xml.etree` has no protection
against an entity-expansion bomb) and is deliberately tolerant of the
export's namespace and attribute-casing quirks, so an export copied
between Windows Server versions still parses. A scope's start/end range
minus its exclusion ranges becomes one or more Kea pools — a Windows
scope that excludes its entire range still imports, as a reservation-only
subnet with zero pools, since that's a real and legal Kea shape. Lease
durations, the option catalog already built for the DHCP-options page,
and MAC/IP reservations (skipping `Both`/`Bootp`-type entries and
anything without a real MAC — Kea's host database wants one) all
translate directly. A superscope becomes a Kea shared network only when
two or more of its scopes are actually selected for import; with just
one, it stays a plain top-level subnet, since Kea has no equivalent of a
single-member superscope. Windows policies — the piece with no direct
Kea analogue — become client classes built the same way the guided
class builder (v5.19.0) already expresses rules, with a policy's IP
range carving a guarded sub-pool out of the scope rather than gating
the whole subnet; anything that can't collapse to one Kea expression
(mixed `Equals`/`NotEquals` conditions, mostly) is skipped with a
warning rather than silently dropped or guessed at.

### The wizard itself

Upload → review → preview → apply, each step read-only until the last.
Review lists every scope with an include checkbox (active scopes
checked by default) and lets you adjust the subnet ID or name before
anything touches live state. Preview computes the merged config,
validates it with `kea-dhcp4 -t`, and shows a real diff against what's
running now — apply is refused if Kea would reject the result. Applying
pushes the config, restarts Kea, adds the queued reservations one at a
time through the live API (one bad row doesn't block the rest — failures
are listed at the end, same per-row error handling as the existing bulk
reservation CSV import), and registers the new subnets with Jen. It
only ever writes to the primary Kea server — an HA partner needs syncing
the way any other config change already does. In-flight import state
lives in a module-level dict keyed by a one-time token rather than a
database table, safe because Jen runs as a single gunicorn worker; it's
lost on a restart, same tradeoff as the existing config-history plan
cache.

### One honest caveat

No maintainer had a real Windows DHCP export on hand for this release,
so `tests/fixtures/windows-dhcp-export.xml` is hand-authored from
Microsoft's documented export shape rather than pulled from a live DC —
the parser's option-value decoding, especially the classless-static-route
bytes (option 121, and Microsoft's duplicate encoding of it at 249),
is reasoned through against the RFC rather than confirmed against
genuine `Export-DhcpServer` output. Run it against a lab Kea instance
before trusting it with production scopes, and treat the preview diff
as the real safety net it's designed to be — this is called out on the
wizard's own page too, not just here.

## [5.23.0] - 2026-09-12

DDNS becomes a first-class D2 subsystem: Jen can now configure and
monitor Kea's own `kea-dhcp-ddns` daemon, not just the external DNS
provider integrations it already talked to. No migration; `[d2]` and
`[ddns] mode` are both new, entirely optional config sections.

### D2 (kea-dhcp-ddns), end to end

The DDNS page grew from a single log-and-lookup screen into four tabs.
**Status** shows which mode is active (`provider`, `d2`, or `both` —
derived automatically from what's actually configured unless you set
`[ddns] mode` explicitly), per-server `dhcp-ddns.enable-updates`, and
D2's own up/version/statistics — read through the same live Kea API
`/servers` and Health Center already use, so it needs no SSH to
render. **Naming** writes dhcp4's own DDNS block and the ten knobs
that control how a hostname gets built and sent, pushed to every
SSH-configured server with a restart. **D2 Configuration** reads and
writes D2's own config file directly — add or remove forward/reverse
zones and TSIG keys, each push guarded by that specific server's
current config hash so a stale read elsewhere can't silently clobber a
change made in between, tested with `kea-dhcp-ddns -t` before writing,
same lifecycle as every other config edit in Jen. Reverse zone names
are suggested automatically for any subnet whose CIDR is a classful
`/8`, `/16`, or `/24`. **Verify** runs real forward/reverse DNS lookups
through the Jen host's own system resolver, so a green check means
what an ordinary client would actually see — not just what Kea thinks
it sent.

Settings → Kea gains a D2 Control Socket card (same shape as the
existing Kea6 one) for direct-mode deployments where D2 has its own
control socket separate from dhcp4/dhcp6. `jen-kea-helper`'s protocol
version moves to 3 — `"d2"` joins `"dhcp4"`/`"dhcp6"` as a recognized
service everywhere one is accepted; a host still on an older helper
gets a plain "needs v3+" message on the D2 tabs rather than a cryptic
helper error, and is never routed through the legacy root-SSH fallback
for D2 (that path's binary/unit-name logic would have silently treated
a D2 config as dhcp6's).

Viewers see the Status tab only — Naming, D2 Configuration, and Verify
are all either write surfaces or things without a matching read-only
view.

## [5.22.0] - 2026-09-11

`Content-Security-Policy`'s `script-src` no longer needs `'unsafe-inline'`
— every script on every page now runs off a per-request nonce instead.
No migration, no config change.

### A nonce for every script, and no more inline handlers

Every `<script>` tag across the app now carries a fresh, per-request
nonce (`jen/services/csp.py`, `g.csp_nonce`, exposed to templates as
`csp_nonce`), and the roughly 148 inline `on*=` handlers scattered
across templates and the two bundled plugins are gone — converted to
either a single delegated dispatcher added to `base.html`
(`data-confirm` for the existing confirm-dialog flow, `data-href` for
navigation, `data-submit` for submitting the closest form) or a named
function bound with `addEventListener`, delegated wherever the element
lives inside an HTMX-swapped partial rather than bound directly (a
direct binding doesn't survive the swap). `htmx.config.allowEval` is
now `false`, closing the eval-based escape hatch htmx otherwise keeps
open for `hx-on` attributes and `js:` expression prefixes this app
never used.

`style-src` is unchanged and still allows `'unsafe-inline'` — templates
carry over 1,200 inline `style=""` attributes, and hardening that would
mean rewriting the presentation layer, not converting a fixed,
enumerable set of event handlers. See `docs/ARCHITECTURE.md` §3.8 for
the full reasoning and the tradeoff this leaves open.

The change shipped in two steps so a missed conversion spot couldn't
take the app down: the nonce-based policy ran as
`Content-Security-Policy-Report-Only` alongside the old, still-inline-
permitting enforcing header first, then was promoted to enforcing once
nothing turned up. `tests/test_csp.py` now guards the whole thing going
forward — nonce present on every script, zero inline handlers anywhere
in the app (checked repo-wide), no `javascript:` hrefs, and the header
nonce always matching what the page actually renders.

### Registry-installed plugin copies are not fixed by this release

`plugins/ipam/` and `plugins/network-discovery/` bundled in this repo
got the same conversion as every other template. The plugin *registry*
(Settings → Plugins) installs each plugin from its own separately
versioned repository, pinned to a release tag that predates this work
— installing or updating either plugin from the registry still pulls
the old templates with inline handlers. Under the new script-src those
buttons simply do nothing (no error, no crash) until each plugin's own
repository ships this same fix and `plugins/registry.json` is re-pinned
to a new tag in a later release. Anyone running IPAM Lite or Network
Discovery from the registry should expect this until then.

## [5.21.1] - 2026-09-11

Plugin installs now verify a real checksum unconditionally — closing
the last gap flagged when checksum verification first shipped in
v5.3.3. No migration, no config change.

### A missing plugin checksum is now refused, not a warning

Installing a plugin has checked its downloaded `plugin.zip` against a
`sha256` in the registry since v5.3.3, but a registry entry with no
checksum at all was let through anyway, logged as a warning — a
deliberate transition state at the time, since neither plugin that
existed then (IPAM Lite, Network Discovery) had a trustworthy checksum
to give it. That transition is over: both entries in
`plugins/registry.json` now point at a specific release tag in their
own repository (never the moving `main` branch) and carry the real
checksum of that tag's package. A missing checksum is refused outright
now, exactly like a mismatched one always was.

Auditing the two existing entries for this found IPAM Lite's `main`
had already moved two releases past what the registry still claimed —
this release also brings the registry's version, description, and
migration list back in sync with what's actually shipping, and removes
the mechanism that used to paper over that kind of drift automatically
(live-fetching each plugin's current manifest on every registry page
load, which only worked cleanly while `download_url` pointed at a
moving branch; pinned to a release tag, it could report a version that
no longer matches what actually gets downloaded and checksummed). The
registry file itself is the source of truth again, updated by hand
each release — see the new `plugins/README.md` for the checklist.

## [5.21.0] - 2026-09-11

The Servers page becomes an HA operations console: live local/remote
state straight from Kea, a lease-count comparison across the pair, and
Kea's own HA commands as confirmed, audited buttons — instead of having
to reach for `kea-shell` or a raw `curl` against the Control Agent to
do the same thing. No migration, no config change.

### HA status, at a glance

Any server whose Kea has the `libdhcp_ha.so` hook loaded now shows an
HA Status panel: this server's role and state, the partner's
last-known state and how long ago it was heard from, and
unacked-clients-left with a warning badge once it's down to 2 or fewer
— the point at which the partner is about to be declared down. A
collapsed section underneath shows the HA config itself (mode, timers,
peers) for anyone who wants to confirm it without SSHing in. Below the
server grid, a new Compare Leases table cross-tabulates each subnet's
assigned-address count across every server, highlighting any row where
they disagree — expected to be zero, or a small transient difference
under load-balancing, never a hard failure on its own.

### The HA commands, as buttons

Heartbeat (re-check state right now) needs only admin; sync, scopes,
continue, start/cancel maintenance, and reset all need superadmin,
since they change what Kea is actually doing. Sync in particular
determines the partner's name from this server's own configuration —
never trusting a value a form could be made to submit — so it always
pulls from the correct partner in the pair. Every button asks for
confirmation first and writes an audit row; a command Kea refuses
flashes Kea's own explanation rather than a bare failure.

## [5.20.0] - 2026-09-11

The second half of the same self-audit that produced 5.19.1: the items
that change stored data or a numbering contract, rather than fix an
outright bug, so they land one release later as a MINOR. `sudo
./install.sh` or the in-app update runs a new migration (21) and
re-encrypts existing config history automatically; nothing to do by
hand.

### Server numbers are now permanent, not renumbered on every save

`[kea_server_N]` section numbers used to be renumbered contiguously
every time you saved Settings → Kea → SSH, which quietly reassigned
config history, recorded helper status, and every `/servers/<id>` URL
to whatever server now happened to occupy that number. Delete the
middle server of three and the survivor after it silently inherited
the deleted one's entire history. Saving no longer renumbers anything:
each server keeps its own section number for life, removing one leaves
a gap, and that's the expected, permanent shape now — not a transient
state to clean up.

### Config history: encrypted at rest, masked by default, and a hash that says what it hashes

Three related fixes to the config-history feature added in 5.16.0:

- **Encrypted at rest.** Every stored revision is now encrypted with
  the same key already protecting MFA secrets and alert credentials —
  a database dump no longer hands over Kea DB passwords, HA peer
  credentials, or DDNS TSIG keys in plaintext.
- **Masked by default.** The diff and the download both redact
  password- and secret-shaped keys to `********`. A superadmin can
  still download the real body, gated behind the same 10-minute
  step-up re-auth as other sensitive actions and recorded in the audit
  log every time.
- **A hash that says what it hashes.** The stored SHA used to be one
  of two different quantities — the helper's raw-bytes hash, or a
  Jen-computed stand-in for hosts without one — with no column saying
  which. A host upgrading from helper v1 to v2 got a spurious
  "changed outside Jen" entry on its first v2 read, and every restore
  attempt after that conflicted permanently, because the two
  quantities were being compared against each other. Revisions now
  record which kind of hash they hold, the v1→v2 crossover is recorded
  as a fresh baseline instead of an external change, and restore only
  trusts a stored hash it can actually compare against — reading the
  live one first when it can't.

### Health Center now catches a helper host that still has the old root grant

A Kea host could have the current `jen-kea-helper` installed **and**
still have the old `NOPASSWD: /usr/bin/python3` sudoers grant sitting
around from before it was installed, and nothing said so — Health
Center's helper check only looked at the recorded version. The helper
version check now also records whether that legacy grant is still
present, and both Settings → Kea → SSH and Health Center flag it.

### install.sh rolls back its files outside /opt/jen, too

`install.sh` writes four files outside the versioned release tree on
every install — the systemd unit, the sudoers grant, and the
root-privileged self-update script and its own unit — and until now
rollback only ever flipped the release symlink back, leaving those
four files on the new release if something failed after they were
overwritten. The installer now snapshots them immediately before
writing new ones and restores all four (the sudoers file only after
`visudo` validates it) as part of any rollback, and rollback now fires
automatically on any fatal error during an upgrade, not only a failed
service start. This is exercised on the next real upgrade rather than
in CI, which has no root or systemd to install onto.

## [5.19.1] - 2026-09-11

A self-audit of the 5.16.0–5.19.0 line, cross-checked against an
external review, found five real bugs and two unimplemented spec
items. All are fixed here; none needs a migration or a config change.
`sudo ./install.sh` or the in-app update.

### HA pairs: every subnet edit has conflicted on the second server since 5.16.0

The optimistic-concurrency guard added in 5.16.0 read the SHA of the
**active** server's `kea-dhcp4.conf` once and sent that same value as
the expected SHA to **every** SSH-configured server. Two servers in an
HA pair never have a byte-identical config file — each has its own
`this-server-name` at minimum — so the second server has refused every
single edit with "changed since you opened this form" for three
releases, even though nothing had actually changed on it. The edit
forms now carry one SHA per server, and each server's write is checked
only against its own file. If you run a single Kea server this never
affected you; if you run HA, every edit to a subnet since upgrading to
5.16.0 has needed a second attempt or a manual restart on the standby.

### The helper "Update helper" button was a no-op

Settings → Kea → SSH has shown an "Update" affordance since helper v2
shipped in 5.16.0, but pressing it on a v1 host did nothing — the
install code considered any installed version "already there" instead
of comparing against the version Jen actually wants. It also trusted
the remote script's own printed version number rather than confirming
the copy landed. Both are fixed: the button now upgrades a v1 host to
v2 for real, and verifies the upgrade by asking the freshly-copied
helper its own version. The Settings table and the Health Center now
both flag a helper that's installed but behind, not just one that's
missing entirely.

### Smaller fixes

- **Creating** a shared network had no `all_subnets` check, though
  deleting one has since Q10 — a subnet-restricted admin could add a
  network into the live config.
- A hand-edited config with a gap in its `[kea_server_N]` sections
  (`kea_server_2` and `kea_server_4` with no `_3`, say) silently hid
  every server after the gap, everywhere Jen reads the server list.
- The "Author a starting config" wizard wrote one shared interface list
  into every target server, so an HA pair with different NIC names
  (`ens18` vs `eth0`) got the wrong one on whichever server wasn't
  first; each server can now override it.
- A client class ticked "only in additional list" but never attached
  anywhere as an Additional class is silently never evaluated by Kea —
  Jen now warns about it, both after Save and on the class's edit page.
- The class-expression preview raised a bare 500 if the SSH validation
  step failed instead of showing an error row.

## [5.19.0] - 2026-09-11

Client classes: a guided rule builder for Kea's `Dhcp4.client-classes`,
a config-test preview before anything is saved, and a checklist for
attaching each class to subnets, pools, and shared networks.
`sudo ./install.sh` or the in-app update — nothing to do by hand.

### Client classes, without hand-writing Kea expressions

**Subnets → Client Classes** manages the list Kea evaluates against
every incoming packet, in order. Most classes reduce to one of a small
set of shapes — a vendor class string, a MAC address or OUI, a relay
circuit/remote ID, a hostname, or membership in another class — and the
new guided builder covers exactly those: pick a field, an operator, a
value, combine several with all/any, optionally negate. Anything the
builder can't express drops to an **Advanced** tab for a raw Kea
expression. Opening a class whose expression doesn't match what its
saved guided rules would produce — because it was hand-edited — opens
in Advanced mode with a notice, rather than quietly clobbering the hand
edit on the next save.

As you edit, Jen shows the expression it's about to write and runs it
past Kea's own config test with the candidate class inserted into a
copy of the live config, so a broken expression shows Kea's own
rejection before Save pushes anything.

### Guard or additional, and the 2.7.4 rename

A class can gate eligibility for a subnet/pool/shared-network (a
*guard*) or just attach options without gating anything (*additional*).
Once a class exists, its edit page lists every subnet, pool, and shared
network with a checkbox for each. Kea 2.7.4 renamed the attachment keys
(`client-class` → `client-classes`, `require-client-classes` →
`evaluate-additional-classes`, `only-if-required` →
`only-in-additional-list`); Jen reads both spellings everywhere and,
when writing, keeps whatever spelling a config already committed to.

Deleting a class still attached anywhere, or still named in another
class's `member(...)`, is refused with the list of what's using it.
Subnet cards gain a "Classes: a, b" line alongside the existing options
line.

## [5.18.0] - 2026-09-11

A catalog-driven editor for DHCP options at every level Kea supports,
with a view that shows which value actually wins. `sudo ./install.sh`
or the in-app update — nothing to do by hand.

### DHCP options, at the level they're actually set

Before this release, an option outside the handful the Edit Subnet form
covers (router, DNS) meant hand-editing `kea-dhcp4.conf`. **Subnets →
Options** now edits `option-data` at global, shared-network, subnet, and
pool level, with a catalog of Kea's common DHCPv4 options — NTP, TFTP
server, boot file, classless static routes, and two dozen more — each
validated against its real type before anything reaches Kea. Anything
not in the catalog is a **Custom code**, written as raw hex.

Each subnet card now shows an "Options: N here · M inherited" line
linking straight to that subnet's view.

### See what's actually in effect, and why

Options set at more than one level don't merge — the most specific one
wins (pool > subnet > shared network > global). The new "Effective
options" panel, shown for a subnet or pool, lists the value that's live
and, struck through, every less-specific value it overrode. No more
guessing why a subnet doesn't seem to be picking up a global NTP server
you *know* you set.

Routers and DNS servers at the **subnet** level stay on the Edit Subnet
form, which already owns those two fields — the Options page shows them
as "managed by Edit form" there and refuses a write, so there's no way
to have the two forms silently fight over the same value. The same
options at every other level are ordinary, editable entries.

## [5.17.0] - 2026-09-11

Authentication and host-hardening polish — seven independent items.
`sudo ./install.sh` or the in-app update; nothing to do by hand. One
new optional config key (`[server] trusted_proxies`) and a small
first-login change (below).

### Changing your own MFA now asks for your password

Enrolling a second authenticator, regenerating backup codes, adding or
removing a trusted device, and a superadmin resetting another user's MFA
all now require that you authenticated — password, plus a code if you
have MFA — within the last 10 minutes. Otherwise Jen shows a short
"confirm your identity" screen first, then returns you to what you were
doing. A stolen live session can no longer be used to quietly swap
someone's second factor. A failed confirmation counts toward the same
lockout as a failed login.

### Sign-out is a button; sessions are cleared

`/logout` is POST-only now — a `GET` shows a confirm page. A stray link,
an `<img>` tag, or a browser prefetch can't end your session. The whole
session is cleared on every login and every logout, so nothing a
pre-authentication request left behind can carry into an authenticated
one.

### Running behind a reverse proxy

New `[server] trusted_proxies` — a comma list of proxy IPs or CIDRs. When
a request comes from one of them, Jen reads the real client IP from
`X-Forwarded-For` and the scheme from `X-Forwarded-Proto`, so rate
limiting, the audit log and MFA device records see the actual client
instead of the proxy. Requests from any other address ignore those
headers. With the setting on, Jen marks its session cookie `Secure` and
sends HSTS (the proxy is expected to terminate HTTPS), and passes the
same list to gunicorn. Documented in the admin guide and
`jen.config.example`.

### systemd sandboxing

`jen.service` now runs with `ProtectSystem=strict` (only `/etc/jen` and
`/var/lib/jen` writable), `PrivateTmp`, `PrivateDevices`, and the
`Protect*` / `Restrict*` family. It deliberately does **not** set
`NoNewPrivileges` / `CapabilityBoundingSet` — Jen shells out to `sudo`
for the self-updater and needs the setuid transition. If a directive
turns out to be wrong on your box, the in-app updater snapshots the unit
and rolls back on a failed health check.

### No default "admin" password

A fresh install with no `JEN_INITIAL_ADMIN_PASSWORD` (and where you
weren't prompted for one) no longer seeds the literal password `admin`.
Jen generates a random one, writes it to
`/var/lib/jen/initial-admin-password` (mode 0600) and prints it to the
log, still forces a change on first login, and deletes the file once you
complete that change. The guided installer is unchanged — it always
prompts.

### Also

- The audit log and the rate-limit counter resets are written
  synchronously now, not on a background thread — a security event can't
  be lost to an error nobody sees, and it's there the instant the
  response returns.

## [5.16.0] - 2026-09-11

Kea config history, and an optimistic-concurrency guard on every config
write. `sudo ./install.sh` or the in-app update; then, once per Kea host,
press **Settings → Kea → SSH → Install helper** to move it to helper v2
(a v1 host keeps working with a weaker guard — see below).

### Every config Jen writes is now saved, diffable, and restorable

Before this, a subnet edit that broke something left you with a
`.bak` file on the Kea host and `journalctl`. Now every config Jen
applies to a host is recorded in Jen's database — who, when, why, and the
full config — under **Servers → Config history** on each server card. A
revision page shows a unified diff against the previous one (every line
HTML-escaped — the config never renders as markup), a **Download JSON**
link, and, for superadmins, **Restore this revision**: it re-validates
the old config with `kea-dhcpX -t`, re-applies it, and restarts Kea.

Jen also notices changes made *outside* Jen. If someone hand-edits
`kea-dhcp4.conf` on the host, the next time Jen reads it the difference
is captured as an **external** revision, so the history stays complete.

How many revisions are kept per server and service is **Settings →
System → Kea Config History** (default 50). The history pages show a
server's whole config, so — like other cross-subnet views — they require
access to all subnets, not just admin.

### A write is refused if the file changed under you

Open the Edit Subnet form, go make a coffee, come back and save — and in
the meantime another admin changed the same file. Previously one of the
two edits was silently lost. Now the form carries the config's checksum
as it was when you opened it; if the file on the host moved on, the write
is refused before anything is touched:

> The Kea config on kea-01 changed since you opened this form — your
> edit was NOT applied. Reload and try again.

The add-subnet, delete-subnet and shared-network routes carry the same
guard using the checksum read at the top of the request.

### Helper protocol v2

This needs a new capability on the Kea host, so `jen-kea-helper` goes to
`HELPER_VERSION = 2`:

- `read-config` returns the SHA-256 of the raw config-file bytes
  (whitespace included — the point is to catch hand edits).
- `apply-config` takes an optional `expect_sha256` and, when given,
  holds an exclusive `flock` on a sidecar lock file while it re-checks
  the hash and does the atomic replace — so the guard above is enforced
  on the host, not just in Jen.
- Every response now carries `helper_version`, so Jen learns a host's
  real helper version from any operation.

`JEN_HELPER_MIN_VERSION` stays 1. A host still on **helper v1 or the
legacy `python3` path keeps working** — Jen falls back to a best-effort
"re-read and compare" guard and flashes *"No atomic guard on <host>"*
once per request, and it does **not** capture out-of-band changes on
those hosts (there's no checksum to compare). **Settings → Kea → SSH**
shows an "upgrade available" hint for a v1 host; **Install helper**
re-copies the current file.

### Under the hood

- New table `kea_config_revisions` (migration 20). `MEDIUMTEXT`, not
  `JSON` — the body is stored as `json.dumps(cfg, indent=2,
  sort_keys=True)` so diffs are stable and it sidesteps the MariaDB
  `json_valid` CHECK.
- `jen/services/config_revisions.py` — record / list / diff / prune /
  restore-support, all best-effort: a failed history write never fails
  the config apply that triggered it.
- `kea_host.read_config_versioned()` returns `(config, sha)`;
  `read_config()` is now a thin wrapper, so existing callers are
  unchanged. `apply_config()` gained `expect_sha256`, `summary` and
  `source` keyword arguments.

## [5.15.0] - 2026-09-11

Shared networks. `sudo ./install.sh` or the in-app update — nothing to do
by hand.

### Subnets inside a shared network were invisible

If any of your subnets lived inside a Kea `shared-networks` block, Jen
never showed it. It was absent from the Subnets page and the dashboard,
its pool wasn't counted anywhere, editing it silently did nothing, and
**config-drift reported it as missing from Kea** — a standing false
alarm. Every config-get consumer now iterates shared networks too
(`jen/services/kea_config_view.py`); a config with no shared networks
behaves exactly as before.

### Managing shared networks

On the Subnets page (admin, SSH configured):

- Cards are grouped under a **Shared network: `<name>` · `<interface>`**
  heading, with a **shared** chip on nested cards.
- A per-card dropdown **moves** a subnet between the top level and any
  shared network.
- **New shared network** creates an empty one; the Add Subnet form has a
  shared-network picker; **Delete network** removes an empty one.
- Creating or deleting a network needs access to all subnets; moving a
  subnet needs access to that subnet.

Kea semantics: subnets in one shared network share the whole pool space,
and client classification is per network. Renaming isn't supported (Kea
has no rename) — delete the empty network and recreate it.

### Also

- New admin banner when `/var/lib/jen` is missing or unwritable ("content
  directory not set up — run `sudo ./install.sh`"), the same way the
  incomplete-venv banner works. A box that upgraded 5.12 → 5.13 with the
  in-app button never ran the root-side content migration, so backups and
  uploads were failing with no visible cause.

## [5.14.1] - 2026-09-10

Housekeeping. A `sudo ./install.sh` upgrade (or, from 5.14.0, the in-app
button) is all that's needed.

### Changed

- **Spelling is now American throughout** — comments, docstrings, log
  lines, UI labels and docs. ~130 words: `color` → `color`,
  `behavior` → `behavior`, `utilization` → `utilization`,
  `initialize` → `initialize`, and so on. No configuration keys, form
  fields, route names or database values were British to begin with, so
  nothing an operator has stored changes.
- One Health Center check id changed with it: the JSON at
  `/health-center/data` now reports `pool_utilization` (was
  `pool_utilisation`). If you script against that endpoint, update the
  key name.
- The README shows real screenshots (dashboard, leases, subnets,
  settings) instead of the mock SVG preview.

Versioned release directories and an atomic upgrade. **The first upgrade
to 5.14.0 must be run with `sudo ./install.sh`** — see "Upgrading" below.

### Why

Through 5.13.x an upgrade overwrote `/opt/jen` in place: a copy of the
new files on top of the old, a shared virtualenv that `pip` mutated
before anything was proven, and a rollback that copied a snapshot back.
If a release needed a new library the rollback couldn't truly undo it,
and a failure mid-copy left the tree half-updated.

### What changed

- **Each release is its own directory.** `/opt/jen/releases/<X.Y.Z>/`
  holds `app/` (the full tree) and `venv/` (a virtualenv built for that
  release's `requirements.txt`). `/opt/jen/current` is a relative symlink
  to the live one.
- **The install is atomic.** Both the installer and the in-app updater
  build the entire release under a staging directory — extract, build the
  venv, `pip`, byte-compile, import-check — and then do one
  `os.rename()` into place plus one `os.replace()` of the `current`
  symlink. Nothing the running install depends on is touched until that
  flip.
- **The rollback is a true point-in-time revert.** A failed upgrade flips
  `current` back to the previous release directory, which was never
  touched — its code *and* its exact dependencies. The previous release
  stays on disk as a hand-rollback target:
  `sudo ln -sfn releases/<old> /opt/jen/current && sudo systemctl restart jen`.
- **`jen.service`** now runs `/opt/jen/current/venv/bin/python
  /opt/jen/current/app/run.py`. `run.py` keeps a re-exec shim as a safety
  net for Docker and still-flat boxes.
- **The flat `/opt/jen/{jen,run.py,templates,static,plugins,venv}` is
  removed** once the versioned layout is live. Docker stays flat (the
  container is the isolation).
- The old `.staging-*` and `.rollback-*` directories, `.failed` releases,
  and all but the newest spare release are pruned automatically.

### Upgrading

The updater already on a 5.13.x box is the flat one. It will install the
5.14.0 files — the new `jen.service` included — but there is no `current`
symlink yet, so the new unit can't start: the box **fails the health
check and cleanly rolls back to 5.13.0**. Run `sudo ./install.sh` once
(it builds the versioned layout, activates it, and removes the flat
leftovers). Every in-app update from 5.14.0 onward is the atomic path.

## [5.13.0] - 2026-09-10

User content moves out of the application tree, and `/opt/jen` becomes
root-owned and read-only to the service account. A `sudo ./install.sh`
upgrade does the whole migration; there is nothing to do by hand.

### Why

Through 5.12.x the `www-data` service account needed write access to
parts of `/opt/jen` that it also executes — custom brand icons, the
uploaded favicon and nav logo, database backups, registry-installed
plugins, and the secret-key / MFA-key fallbacks all lived under the
application tree. That is a persistence foothold: any bug that lets an
attacker write a file as `www-data` lets them drop a `.py` file Jen
imports and have it run on the next restart. Splitting the writable
content out means the entire code tree can be `root:root` and read-only
to the service account, the same posture the bundled virtualenv has had
since 5.8.0.

### What changed

- **New content directory, `/var/lib/jen`** (`$JEN_ROOT/var` in a source
  checkout; override with `JEN_CONTENT_DIR`). It holds `icons/`,
  `branding/` (favicon, nav logo), `backups/` (database backups),
  `plugins/` and `plugins-enabled/` (registry-installed plugins and their
  enable markers), and `keys/` (the `.secret_key` / `.mfa_key` fallbacks
  used when the `/etc/jen` copies are absent). It is `www-data`-owned,
  mode `0750`, and — like `/etc/jen` — never touched by an upgrade.
- **`/opt/jen` is now `root:root`, `a+rX`.** `install.sh` and the in-app
  self-updater both chown the tree to root after copying files and
  byte-compile it as root. `jen/`, `templates/`, `static/` and `plugins/`
  are removed and re-copied wholesale on each upgrade rather than merged,
  so a rollback restores exactly the previous release's files instead of
  leaving new assets mixed in with old templates.
- **Migration is automatic and reversible.** The installer and the
  updater move the old locations into `/var/lib/jen` *before* the file
  swap, so the pre-migration state is inside the rollback snapshot. On
  top of that the app itself best-effort *copies* anything still in an
  old path into the content directory on every boot — idempotent, never
  clobbering, never able to crash startup — which also picks up the
  Docker `jen-icons` named volume.
- **Serving.** Custom icons and branding are served by a new blueprint at
  `/content/icons/<name>.svg` and `/content/branding/<file>`; the old
  `/static/icons/custom/…` and `/static/nav_logo.*` URLs are gone.
- **Removing a custom favicon** now falls back to the shipped default
  instead of leaving the page with none.
- **Bundled vs registry plugins.** `ipam` and `network-discovery` ship in
  `/opt/jen/plugins` and are read-only; a copy installed from the
  registry lands in `/var/lib/jen/plugins` and wins. Uninstalling a
  bundled plugin disables it rather than trying to delete release-owned
  files.

### Docker

The compose files gain a `jen-content` volume at `/var/lib/jen`. The old
`jen-icons` volume stays mounted for this one release so the app can
migrate it; once the first upgraded start has succeeded you can drop that
line and `docker volume rm jen-icons`. See `docs/docker.md`.

### Also — the Settings landing page is fast again

Opening **Settings** took about three seconds. Two of the little status
hints on that page were the cause. The "N backups" hint called a routine
that decompresses and JSON-parses every database backup file just to read
its metadata header — seconds of work once daily backups accumulate, when
all the hint needs is a file count. And the Kea reachability probe used
the default 10-second HTTP timeout, so an unreachable Kea stalled the
whole page. The backup hint is now a directory listing, and the probe
runs on a 3-second timeout. No other page did the backup decompression,
which is why only the landing menu was slow.

## [5.12.0] - 2026-09-10

The Health Center.

### One page that tells you what's wrong

**Network → Health** (`/health-center`) runs a fixed list of read-only
checks and shows `ok` / `warn` / `fail` / `skip` for each, with a
one-line detail and a link straight to the page that fixes it: Kea
reachability and version, HA state, whether the `host_cmds` / `lease_cmds`
/ `ha` hooks are loaded, clock skew between Kea and Jen (read off the
HTTP `Date` header — Kea has no clock command), config drift, pool
utilization and snapshot freshness, kea-dhcp-ddns reachability and its
error counters, TLS certificate expiry, both database round trips, the
schema version, whether the `jen-kea-helper` is installed on each SSH
host, and whether the background workers are running.

It is **read-only** and does **no SSH at render time** — every check
uses the Kea HTTP API, the two databases, local files, or state Jen
already persisted. That's what makes it safe for a `viewer` to open and
safe to poll; the page auto-refreshes every 60 seconds. A
subnet-restricted user sees only their own subnets in the capacity
checks. `/health-center/data` returns the same run as JSON for
scripting.

### Also

- New **TLS certificate expiring** alert — fires once as the certificate
  crosses 30, 7, and 1 days remaining, and resets when a renewed one is
  installed. Configure it under Settings → Alerts & Integrations like any
  other alert type.
- The `openssl x509` certificate-reading logic moved from the settings
  route into `jen/services/certs.py` so the check and the alert share it;
  no behavior change to the Settings → Access & Security page.

## [5.11.1] - 2026-09-10

Housekeeping — a wider lint net and the OUI table out of the code. No
behavior change; a `sudo ./install.sh` upgrade is all that's needed.

### Changed

- Ruff's rule set gains `flake8-simplify` (SIM), `flake8-comprehensions`
  (C4), `flake8-pie` (PIE) and `RUF100` (stale `# noqa`). The one-time
  cleanup pass behind them is mechanical: nested `with` statements
  collapsed into a single multi-context `with`, `try/except/pass` blocks
  that only swallow an error rewritten as `contextlib.suppress`,
  `dict(a=1, …)` call-style construction turned into `{"a": 1, …}`
  literals, and a scattering of redundant comprehensions and `.keys()`
  calls tidied. `SIM108` (rewrite `if/else` as a ternary) is left off on
  purpose — it trades readability for brevity. `run.py`'s venv re-exec
  guard deliberately keeps its literal `try/except`: the test suite
  slices it out and runs it as a standalone script, so it has to stay
  dependency-free.
- The MAC-prefix (OUI) vendor table — roughly 1,350 `"00:1a:2b" →
  ("Vendor", "type", "icon")` entries that made up 1,300+ of
  `jen/services/fingerprint.py`'s 1,700 lines — moved into a plain
  `jen/services/oui_db.json` data file that the module loads once at
  import. Lookups resolve to exactly the same vendors as before.
  `scripts/oui_to_json.py` regenerates the file. It travels inside
  `jen/`, so `install.sh` and the in-app updater pick it up with no
  packaging change.

## [5.11.0] - 2026-09-10

The privilege boundary on the Kea hosts.

### `jen-kea-helper` — one sudoers line instead of root

Until now, everything Jen did on a Kea host — editing a subnet, authoring
a config, restarting a daemon, reading the DDNS log, installing a Kea
package — was done by generating a Python script on the Jen host, piping
it over SSH, and running it as root. The documented Kea-side sudoers grant
was therefore `NOPASSWD: /usr/bin/python3`, which **is** root: a
compromised Jen process was root on every Kea box it managed. This was the
largest unaddressed item in the threat model (`docs/ARCHITECTURE.md`
§3.3).

`jen-kea-helper` replaces that with a small, fixed-function, root-owned
script at `/usr/local/sbin/jen-kea-helper` behind **one** sudoers line:

```
youruser ALL=(root) NOPASSWD: /usr/local/sbin/jen-kea-helper
```

Jen calls it as `sudo -n jen-kea-helper <op>` with a JSON request on
stdin and gets a JSON reply. It exposes a closed set of operations
(`read-config`, `test-config`, `apply-config`, `service`, `tail-log`,
`install-package`), validates every path itself (Kea configs must sit in
`/etc/kea` or `/usr/local/etc/kea`; logs must resolve under `/var/log`),
and **never executes anything it is handed** — stdin is data only. There
is deliberately no self-update operation.

**Install it** from **Settings → Kea → SSH** (one click per host, while
the old grant is still present), or by hand — see the Admin Guide → Kea
host helper. The page shows `v1` for each host once it is reachable.

### The legacy path stays, banner-warned

A Kea host that does not have the helper yet falls back to the old
`sudo python3` path automatically. Jen shows an admin banner naming every
such host and flashes a warning on each use. **The fallback is not
removed** — a host still on it keeps working. Once every host shows the
helper you can delete `/etc/sudoers.d/jen` (the `python3 = root` grant).

### Config editing moved into Jen

As a by-product, the seven near-identical remote-script builders are gone.
Subnet add / delete / edit (v4 and v6) now read the config, mutate it in
pure Python (`jen/services/kea_config_edit.py`), and push the result back
through the helper. The Servers-page restart button and the DDNS log read
no longer shell out to `ssh` directly.

### Also

- Removed a stale committed symlink (`templates/templates`, from v4.4.10)
  that shipped in every release tarball and made a plain `tar xzf` fail.
- `.gitattributes` pins LF on the shipped scripts so a Windows checkout
  can't break a `#!` line.

## [5.10.4] - 2026-09-10

A patch for four small things, two of which have been quietly broken
since 5.9.0.

### The in-app updater refreshes the page again

Trigger an update from Settings and Jen tells you "this page will
refresh automatically once Jen is back." It hasn't, since 5.9.0 — and
not because of the virtualenv work, which is where the finger has been
pointed. The 5.9.0 Settings reorganization moved the update overlay and
its restart-poller onto the System page, but the update trigger kept
redirecting to the Kea page, which has neither. So the update ran to
completion and the browser just sat there until you reloaded by hand.
The trigger now sends you to the page that actually carries the
overlay. The overlay's own "give up and tell the operator" timers were
also too short — 60 and 90 seconds against a server-side health window
that alone is 90 seconds — and now allow three minutes.

### A fresh install could not save its own settings

`install.sh` wrote `/etc/jen/jen.config` owned by `root`, in a step
that runs *after* the one that hands the application tree to the
service user. On a fresh 5.9.0–5.10.3 install that left the file
root-owned, and the running service — which rewrites it on every
Settings save — got permission denied every time, until the next
`sudo ./install.sh --upgrade` happened to fix the ownership as a side
effect. The installer now assigns it to the service user, and Jen
writes the file atomically (to a sibling temp file, then an atomic
rename), which only needs write access to the directory. **An
already-affected box heals itself on the first successful Settings save
after upgrading to 5.10.4** — no manual `chown` needed. The atomic
write also means an interrupted save can no longer truncate the config
to nothing.

### /about and the API docs stop showing deployment detail to viewers

The About page listed the HTTP and HTTPS ports, the on-disk config and
application paths, and the Kea SSH host to every signed-in user; the
API documentation page pre-filled its examples from a list of every
active API key's name and prefix, even though the key-management page
itself is admin-only. Both are now limited to admins and superadmins.
(The About page also now actually fills in the port and SSH-host rows,
which it never did — admins were looking at blank cells.)

### The login-attempt table is pruned hourly, not per attempt

Every failed login ran a "delete rows older than 24 hours" sweep of
the rate-limit table. The row insert that the lockout logic depends on
is still synchronous; the cleanup now runs at most once an hour.

## [5.10.3] - 2026-09-09

5.10.2 made single-server direct mode correct. This makes the
**multi-server** case correct too, and stops accepting mTLS material it
can't actually use. All bug fixes and validation on features that already
shipped — no new config keys, no manual upgrade steps.

### A standby's IPv6 endpoint is its own

In `ca` mode, an HA standby with no `api6_url` was sending **every DHCPv6
command to the primary**, with the primary's credentials. Jen's endpoint
resolution consulted the `[kea6]` globals before falling back to the
server's own `api_url` — and those globals are the *primary's* `[kea6]`
values, which in `ca` mode are just the primary's `[kea] api_url`. Server
status, config-drift checks, v6 subnet reads and v6 reservation writes
all pass a real server, so all of them were affected.

A server's v6 endpoint is now that server's: its `api6_url` /
`api6_user` / `api6_pass`, else (in `ca` mode) its own `api_url` and
credentials. `[kea6]` is the primary's per-daemon override and reaches
the primary the same way it always did.

### Reordering servers no longer swaps their passwords

Settings → Kea → Additional Servers rebuilds every `[kea_server_N]`
section on save. It used to carry a blank password field, and any
hand-added key like `ssh_key`, forward from **whatever section number the
row landed on** — so reordering two rows quietly gave each server the
other's `api_pass`, `api6_pass` and `ssh_key`, and deleting the first of
two handed the survivor the deleted server's password. 5.10.2 documented
the `ssh_key` half as a positional limitation; the password half was a
credential swap.

Each row now carries its original section number, and preservation
follows the server. Sections are also renumbered contiguously: a row with
a blank API URL used to leave a gap, and Jen stops reading
`[kea_server_N]` at the first gap — so every server after a blank row was
invisible.

### Authoring binds each server's own address

"Author a starting config" detected one bind address on the first Kea
server and wrote it into every target server's control socket. An HA pair
has two management IPs, so the second server was told to bind an address
it doesn't have — which pushes you toward `0.0.0.0` just to make the
error go away. There is now one bind picker per server, offering that
server's own detected addresses and defaulting to the address Jen dials
for it. A server with no bind address chosen fails only itself.

Relatedly: in direct mode for DHCPv6 with no v6 socket configured, the
form used to claim the endpoint was plain HTTP on an empty host and only
told you the truth when you hit Preview. It now leads with what's missing.

### The client certificate is checked before it's saved

`api_client_cert` / `api_client_key` were only checked for *existence* —
and existence is a `stat`, which says nothing about whether the files
parse, whether the key matches the certificate, or whether the Jen
service user can read the key at all. A `root:root 600` key passed
validation and then failed every single Kea request. Jen now loads the
pair (and `api_ca`) the way the HTTP client will, as the service user,
and refuses to save material it couldn't use.

### Probe any server, either daemon

Probe always used the primary's URL and credentials, so there was no way
to test a standby. It now takes a server and `dhcp4`/`dhcp6` and resolves
the endpoint the same way the live transport does — the URL and
credentials Jen will actually dial for that daemon on that server. With
no selection it behaves exactly as before.

### Quieter logs with TLS verification off

With `api_tls_verify = false`, urllib3 emitted an `InsecureRequestWarning`
on *every* request, and the dashboard polls. Jen now says it once, as a
log warning naming the setting.

### Not in this release

Per-server client certificates (one `[kea]` pair still covers every
server); replacing the remote `sudo python3` config-push path with a
fixed-function helper; plugin-registry checksums.

## [5.10.2] - 2026-09-09

The Kea 3 direct-control-socket work from 5.10.0/5.10.1 got the transport
right; this release finishes the edges around it — TLS, config lifecycle,
and authoring defaults — from an external review. All of it is optional
and backward-compatible; a `ca`-mode install is unaffected.

### HTTPS direct sockets actually work

5.10.1's "Author a starting config" always emitted an `http` control
socket, even when Jen's own `api_url` was `https://` — so Jen dialed
HTTPS and Kea listened plain HTTP, and they couldn't talk. And Kea's
per-daemon `https` socket defaults `cert-required` to **true** (mutual
TLS), which the admin-guide's HTTPS instructions didn't account for.

- New `[kea] api_client_cert` / `api_client_key` — a client-certificate
  PEM and key on the Jen host, passed to every Kea request. Set both or
  neither; Jen checks each file exists on save. Kea can now demand a
  client cert (its default) and Jen can satisfy it.
- The authoring wizard is scheme-aware: an `https://` endpoint produces a
  `socket-type: https` entry with `trust-anchor` / `cert-file` /
  `key-file`, and `cert-required` is set to `true` only when Jen actually
  has a client certificate configured — never authored as `true` into a
  file Jen then can't connect to.
- The admin-guide's "Direct control sockets" section is rewritten
  secure-first: HTTPS-with-mTLS on a management address is the headline
  example, with a `cert-required: false` variant and a plain-HTTP warning
  box, plus a minimal private-CA `openssl` recipe.

### The authored socket is the endpoint Jen will dial

The generated config is now built **per target server**, from each
server's own `api_url` and credentials via the same endpoint resolution
the live transport uses — not once from the primary's globals. An
HA standby with its own port/credentials gets a config Jen can reach.

- Direct-mode API URLs must include an explicit port (`http://kea:8004`,
  not `http://kea`). A daemon control socket is never on 80/443, and a
  portless URL had Jen dial `:80` while authoring emitted `:8000`. The
  Kea page warns about any portless URL after a mode switch.
- The stale dhcp4 fallback port (`8000`, the old Control Agent port) is
  gone — there's no fallback; a missing port is an error.

### No more 0.0.0.0 by default

5.10.1 hard-coded the authored control socket to bind `0.0.0.0` (every
interface) with no way to choose — a "secure enough on a trusted LAN"
default, not a secure one. The authoring form now offers a **bind
address** picker over the Kea host's detected management IPs, preselecting
the one Jen connects to; `0.0.0.0` is present but flagged "not
recommended" and never the default. A plain-`http` endpoint shows a
"credentials in the clear" warning.

### Config that stays configured

- **Clearing a `[kea6]` override now works.** Blanking a Kea6 API/DB text
  field removes the key so Jen genuinely inherits the v4 value — before
  this a blank field wrote nothing and a stale `…:8006` override could
  survive a `direct → ca` switch and get a CA-shaped payload aimed at the
  v6 daemon's port. Passwords are kept unless you tick a new "Inherit"
  box.
- **Additional Servers no longer drops `api6_url`.** The editor rebuilt
  each `[kea_server_N]` from a fixed field list, so a per-server v6
  endpoint (or a hand-added `ssh_key`) vanished on any unrelated save.
  The form now carries `api6_url` / `api6_user` / `api6_pass`, and keys
  it doesn't manage are preserved.
- Per-server `api6_user` / `api6_pass` now make the full trip from config
  through to the transport.

### Preview no longer shows passwords

The "Preview & Validate" step returned the whole generated config as
JSON, lease-database and control-socket passwords included, into the
browser DOM. Passwords are now redacted (`********`) in that payload; the
real values still reach the remote `kea-dhcpX -t` check.

### Probe a specific URL

The Probe button on Settings → Kea takes an optional URL — it probes just
that endpoint (direct-style, no port-8004 guessing) and, when it answers,
recommends setting it as the API URL. The scheme is never downgraded.

### Not in this release

Per-server or `[kea6]`-specific client certificates (one global
`[kea]` pair for now); replacing the remote `sudo python3` config-push
path with a fixed-function helper (a larger change, tracked separately);
plugin-registry checksums.

## [5.10.1] - 2026-09-09

Completes the Kea 3 work from 5.10.0: **"Author a starting config" now
produces a config Jen can actually reach in `direct` mode.**

5.10.0 added `connection_mode = direct` (talk to each Kea daemon's own
HTTP control socket, since Kea 3.2 removed the Control Agent) but left one
gap: a config generated by Settings → Kea → "Author a starting
kea-dhcpX.conf" still emitted only a Unix `control-socket`. On a fresh Kea
that started with that config, Jen — connecting over HTTP from another
host — had nothing to talk to, and the operator had to hand-add the
`http` socket.

Now, when `connection_mode = direct`, a generated config gets a
`control-sockets` **list**: the Unix socket (kept for `kea-shell` and some
hooks) plus an `http` entry —

- **address** `0.0.0.0` so the Jen host can reach it,
- **port** parsed from `[kea] api_url` (or `[kea6] api_url` for dhcp6),
- **basic auth** from `api_user` / `api_pass`.

The authoring form shows exactly what the `http` socket will be before
you generate, and refuses if the API username/password aren't set (they'd
otherwise become empty basic-auth credentials on a socket bound to all
interfaces). In `ca` mode the generated config is unchanged — the
singular `control-socket` map, exactly as before.

Also: the suggested Unix socket path when no Control Agent config is
found now follows ISC's convention (`/run/kea/kea4-ctrl-socket` /
`kea6-ctrl-socket`).

## [5.10.0] - 2026-09-09

Kea 3 removed the Control Agent. Jen learns to talk to Kea without it.

### Why this matters

ISC deprecated `kea-ctrl-agent` in **Kea 3.0** (it still runs, but logs a
warning at startup) and **removed it entirely in Kea 3.2**. Every release
of Jen before this one could only reach Kea's command API *through* that
Control Agent, so a site that upgrades Kea to 3.2 would find Jen's status
panels, config-drift check, HA state and lease stats all going dark at
once — nothing on the command channel would answer.

Since Kea 2.7.2 each daemon (`kea-dhcp4`, `kea-dhcp6`, `kea-dhcp-ddns`)
exposes its own HTTP control socket. This release adds a second
connection mode that talks to those directly.

### `[kea] connection_mode`

A new, optional config key with two values:

- **`ca`** — the default, and byte-for-byte identical to every prior
  release: one endpoint, commands routed by a `"service"` field. An
  existing `jen.config` with no `connection_mode` line behaves exactly as
  it did before upgrading.
- **`direct`** — Jen posts straight to each daemon's own control socket.
  `[kea] api_url` is the `kea-dhcp4` socket; `[kea6] api_url` is the
  `kea-dhcp6` socket, and in this mode there is **no fallback** from v6 to
  the v4 URL (a `kea-dhcp4` daemon can't answer DHCPv6 commands) — if
  IPv6 is on and `[kea6] api_url` is unset, v6 API calls return a clear
  error instead of being misrouted. The `"service"` field is omitted from
  the payload, which is the portable choice across Kea 3.0.x and 3.2+.

Two more optional `[kea]` keys cover a TLS control socket: `api_ca` (a CA
bundle path on the Jen host that pins verification) and `api_tls_verify`
(default `true`). They only take effect for an `https://` URL, so adding
them changes nothing for a plaintext socket. Client-certificate auth
(`cert-required`) is not yet supported — a follow-up.

This is a backward-compatible, opt-in config addition, so a `sudo
./install.sh` upgrade stays fully automatic with no manual steps —
hence MINOR, not MAJOR. A site staying on Kea 3.0/3.1 with the Control
Agent needs to do nothing.

### Settings → Kea

- A **Connection Mode** selector on the Kea card. The URL field's label
  and help text follow the mode; the IPv6 card's label becomes
  "kea-dhcp6 control socket URL" in direct mode and warns inline when
  IPv6 is enabled with no v6 socket configured.
- **CA bundle path** and **Verify TLS** inputs for an HTTPS socket.
- A **Probe** button. It tries the configured endpoint in the configured
  mode, then a direct socket on the same host at port 8004, and reports
  the running Kea version, which mode answered, and a recommendation
  keyed on the version — "the Control Agent is deprecated, switch to
  direct" for 3.0–3.1 on `ca`, "the Control Agent is gone, you must
  switch" for 3.2+ on `ca`.
- The Kea page shows the same warning as a banner when `ca` mode is
  configured against a reachable Kea ≥ 3.0, and the Settings landing tile
  carries a one-line hint.
- `save-kea` now validates the mode, the URL scheme, and that a given CA
  bundle path actually exists on the Jen host.

### Docs

The Admin Guide gains a **"Direct control sockets"** section: the
`control-sockets` JSON to add to each daemon (keeping the existing `unix`
entry alongside the new `http` one), the 8004/8006 port convention, basic
auth, the TLS knobs, and a warning never to point Jen at an HA peer port
(Kea 3.2's HA hook defaults `restrict-commands` to true). `ARCHITECTURE.md`
and the README requirements list are updated for both paths.

### Not in this release

Authoring a fresh Kea config with the `http` control socket already in it
(so a brand-new Kea is reachable in direct mode without hand-editing) is
deferred to **5.10.1**. Until then, a config generated by "Author a
starting config" needs the `http` `control-sockets` entry added by hand —
the Admin Guide section walks through it.

## [5.9.1] - 2026-09-09

Follow-ups from the 5.9.0 review, plus the capitalization nit.

### A bad certificate upload can no longer take Jen down

The certificate upload checked its inputs textually — "contains `BEGIN
CERTIFICATE`", "contains `PRIVATE KEY`" — and then overwrote the live
files and restarted. A perfectly valid certificate paired with the wrong
private key passed, gunicorn refused the pair at startup, and systemd's
`Restart=always` spun the console into an outage until someone SSHed in.

- **Upload validates first.** The pair (and the CA bundle, if given) is
  loaded with the same `ssl` API gunicorn uses, on temp files, before
  anything under `/etc/jen/ssl` changes. A mismatched key or a truncated
  PEM is refused with the reason and "Nothing was changed." Writes are
  atomic (`os.replace`) and the previous cert/key are kept beside the new
  ones as `.prev`.
- **Startup never crash-loops on a bad pair.** `run.py` loads the on-disk
  pair before launching HTTPS; if it can't, it logs CRITICAL, comes up
  **HTTP-only** so the console stays reachable to fix it, and sets
  `JEN_SSL_DISABLED=1` so the HTTPS redirect, the Secure cookie flag and
  the settings badges all agree that plain HTTP is what's being served.

### HTTP → HTTPS redirect

- **Query strings are preserved.** The redirect used `request.path`, so
  `/settings/databases?tab=backups` over HTTP landed on
  `/settings/databases` — noticeable now that Settings tabs are `?tab=`.
- **The Host header is validated** before it becomes a `Location`: a plain
  hostname, IPv4 or bracketed IPv6 (port stripped), anything else gets a
  400. Applies to both the in-app redirect and the standalone HTTP
  listener (`jen/httpredirect.py`). Low risk in practice — a browser sends
  the URL's own host — but there was no reason to build a redirect from
  an unchecked header.

### Updater

- **The running-process version is authoritative.** After the restart the
  updater must read the installed version back from `/api/v1/health`
  (retried a few times while the app warms up). The on-disk `JEN_VERSION`
  is no longer accepted as "confirmed running" — it only proves the copy
  succeeded, which is not the question.
- **Pruning keeps what recovery might need.** Stale `.rollback-*`
  snapshots are still pruned, but the newest always survives, and a
  snapshot the CRITICAL path marks with `.keep` is never auto-pruned —
  clicking Update again after a failed rollback must not delete the one
  intact copy of the previous release.

### Also

- ShellCheck runs in CI (`-S error` to start) on `install.sh`,
  `uninstall.sh` and `scripts/release_check.sh`.
- Sub-tab and jump-list labels are Title Case ("Updates & System",
  "Plugin Manager", "Audit Log", "Alert Log", "Ports & Threads", …).
- README still pointed IPv6 at "Settings → Infrastructure"; it's Settings
  → Kea.

## [5.9.0] - 2026-09-09

Settings, reorganized. Plus three small hardenings of the in-app
updater from watching a real box go through the 5.8.4 update.

### Settings is seven groups, not nine tabs and a junk drawer

The old Settings area had grown by accretion: an Infrastructure tab
with fourteen cards, a System tab with nine, the same Ports card on
both, SSH split across two tabs, branding in three places, and Jen
updates, plugin updates and Kea package installs each somewhere
different. Users, the audit log, API keys and API docs lived under
Settings because there was nowhere else. On a phone the nine-tab strip
overflowed and a fourteen-card page was a long blind scroll.

It's now organized by what you're trying to do:

| Group | What's there |
|---|---|
| **Kea** | Control Agent (v4 + v6), SSH — host, user, path *and* the key, one card — servers & HA, package status, config drift |
| **Databases** | Jen / Kea connection settings, plus the export, import, backups, schedule and migrate tools as tabs (superadmin) |
| **Access & Security** | MFA policy, session timeout, rate limiting, SSL certificate; Users, API Keys and API Docs as sub-tabs |
| **Alerts & Integrations** | Thresholds, channels, templates, DDNS/DNS provider, Prometheus |
| **Appearance** | Logo, nav color, favicon, brand icons |
| **System** | Jen updates and the plugin summary in one place, ports & threads (one card), restart, audit retention |
| **Logs** | Audit log and the alert delivery log |

- `/settings` is a **landing page** — a grid of the groups with a live
  hint on each (Kea reachable, certificate expiry, users, enabled
  channels, backups, pending restart). On a phone that grid *is* the
  Settings navigation; group pages get an "All settings" link back and a
  jump list of their cards.
- **Database left the top nav.** The top bar is the same for admin and
  superadmin: Dashboard · Management · Network · Settings · About.
  Superadmin-only tools are gated per card, not by hiding menus.
- The navigation is defined **once**, in `jen/routes/settings/nav.py`,
  and `base.html` renders the top links, the mobile drawer and every
  section strip from it. Before, each was a hand-maintained list of
  endpoint names repeated three times and they had drifted.
- Section strips scroll horizontally on narrow screens instead of
  wrapping.

**Nothing changed for forms, bookmarks or the updater:** every POST
endpoint URL is unchanged; the old page URLs (`/settings/infrastructure`,
`/settings/icons`, `/database`, `/users`, `/audit`) redirect permanently
to their new homes, query strings intact. `tests/test_settings_ia.py`
pins all of that — every old URL's redirect, every group's active state,
and that every literal form action in the settings templates still
resolves.

### Updater

- **The health probe is baselined before the swap.** The updater now
  probes the currently-running Jen first; if it can't see a known-good
  app it aborts with `/opt/jen` untouched and says why, instead of
  installing a release and then rolling it back on a false negative —
  which is exactly what the 5.8.2 updater did to a healthy 5.8.4 on an
  SSL box.
- Stale `.rollback-*` snapshots from earlier failed runs are pruned at
  the start of each run (one box had four).
- The CRITICAL "rollback restart also unhealthy" line now names the
  probe URL and says plainly that if `systemctl is-active jen` reports
  active, the probe is what's wrong, not the restored app.

## [5.8.4] - 2026-09-09

Correctness, docs and small security fixes from a full code review of
5.8.3, plus the reason in-app updates were still failing on a
long-lived box.

### In-app update died at the snapshot step

The 5.8.2/5.8.3 updater snapshots `/opt/jen` before swapping files.
`shutil.copytree` followed symlinks by default, and one old install had
a stray dangling `/opt/jen/templates/templates -> (gone)` left behind
by some ancient upgrade — so every update raised ENOENT at the snapshot
and exited with a traceback. Because that happens before the swap,
nothing was damaged; the box just stayed on its old version, and the
update overlay reported "Jen restarted but still reports vX", which was
untrue (Jen never restarted).

- The snapshot (and the rollback restore) now copy symlinks *as*
  symlinks and never follow them. A snapshot failure aborts with a
  plain "could not snapshot — aborting, /opt/jen untouched" line.
- The updater exits early with "Already running vX — nothing to do"
  when GitHub's latest is what's already installed, instead of
  re-downloading and reinstalling it.
- New admin-only `/settings/infrastructure/update-status` (a read-only
  `systemctl show jen-update.service` — no `sudo`, so no sudoers
  change). The overlay polls it and now says **"Update failed (exit N)
  … `journalctl -u jen-update.service`"** when the unit failed, and
  only falls back to "still not confirmed" after 90 s.

### Security

- **Uploaded SVGs are refused if they carry active content.** Custom
  brand icons and an SVG nav logo are served same-origin from
  `/static/` under a CSP that allows inline script, so an SVG with
  `<script>`, an `on*=` handler, a `javascript:` link, a
  `<foreignObject>`, SMIL `<set>`/`<animate>`, an XML entity or an
  external/data `href` was stored XSS by an admin against a superadmin.
  Rejected on upload with a reason; never sanitized.
- **The CSRF exemption for `Authorization: Bearer` requests is now
  scoped to `/api/v1/`.** Before, *any* route skipped the CSRF check
  the moment a request carried a Bearer header — even a bogus one —
  while the session cookie still authenticated it. Not exploitable
  cross-site (a custom header forces a CORS preflight Jen never
  answers), but "a header disables CSRF" was the wrong invariant to
  keep. UI routes now require the token regardless of headers.
- `shlex.quote` on the two remaining remote paths interpolated into
  SSH commands (`kea_authoring.read_remote_json`,
  `kea6._config_exists`). Both were already validated on save; this is
  defense-in-depth.

### Bugs

- **Servers page → Restart** only tried the `isc-kea-dhcp4-server`
  unit. Every other restart in Jen tries `kea-dhcp4-server` first (ISC's
  own packages) and falls back — this one now does too, so the button
  works on ISC-package hosts.
- `login()` carried its own inline copy of the rate-limit check that
  reported the *whole* lockout window as "minutes remaining" rather
  than the time left from the oldest attempt — the same bug 5.8.0 fixed
  on the MFA side — and left `jen.services.auth.is_locked_out()` dead.
  Login now calls the one shared implementation.
- `release.yml` archived `HEAD` rather than the tag: identical on a
  tag push, wrong for a `workflow_dispatch` with a tag input.
- `legacy/jen.py` (the retired pre-2.6.0 monolith, 6,300 lines) is
  export-ignored and no longer ships in the release tarball.
- `scheduler.py` used `datetime.utcnow()` (deprecated in 3.12).

### Docs — the threat model catches up

- `ARCHITECTURE.md` §3.1 still described the pre-5.2.6
  `/tmp/jen_update_install.sh` grant. Rewritten for what `jen-sudoers`
  actually contains and why.
- `ARCHITECTURE.md` §3.3 now states the privilege implication of the
  SSH config push plainly: the Kea-side sudoers line grants
  `/usr/bin/python3`, which is root; a compromised Jen process is root
  on every managed Kea host. A fixed-path helper is the planned fix.
- The Kea-host sudoers instructions in the Admin Guide and
  Troubleshooting were incomplete and out of date (`kea-dhcp4`, `cp`,
  `tee` are no longer run directly; only one unit name; no
  `kea-dhcp6-server`, `tail`, `apt-get`). Replaced with one complete,
  honest block, validated with `visudo -c`.
- `CLAUDE.md`: versioning clarified (layout changes migrated by the
  installer/updater are MINOR), rule 9 (Kea-side sudo changes are
  documented sudoers changes), Kea-host conventions, `|tojson` and SVG
  rules, and the local-verification gotchas moved in from private
  notes.
- The Admin Guide and Installation guide still told people to
  `tar xzf jen-v5.3.3.tar.gz` and `jen-v3.8.0.tar.gz`. Both now use a
  `jen-vX.Y.Z.tar.gz` placeholder, and `scripts/release_check.sh` scans
  every guide for stale numeric references (and no longer needs
  `grep -P`).

### Tests

Subnet-scoped API keys are now tested against every `/api/v1` list and
by-MAC route (nothing covered §3.4's scope claim before); Servers-page
restart pins both unit names; the updater has a real dangling-symlink
snapshot test; the update-status route and the SVG checker have their
own suites.

## [5.8.3] - 2026-09-09

Fixes a bug in 5.8.2's own new post-restart checks, plus two smaller
follow-ups from external review.

### The updater's health check failed on SSL installs

5.8.2 added `service_healthy()` and `_running_version()`, both probing
`http://127.0.0.1:<http_port>/`. On an SSL install that port serves only
`jen/httpredirect.py`'s **301 to `https://<host>:<https_port>/`**, and
`urllib` follows redirects by default — so the probe chased the 301 into
a TLS handshake against a certificate issued for a hostname (or
self-signed), not `127.0.0.1`, which fails validation. The result:
`service_healthy()` timed out and **a perfectly healthy HTTPS upgrade
was rolled back**; `_running_version()` silently fell back to reading the
on-disk string, defeating the point of checking the running process.

Both probes now:

- talk to the app's **real port** — HTTPS directly when
  `/etc/jen/ssl/certificate.crt` + `private.key` are present, HTTP
  otherwise — bypassing the redirect listener entirely;
- **don't follow redirects** — a 301/302/401 is itself proof the app is
  serving;
- **don't verify TLS** on the loopback call (Jen's cert legitimately
  won't match `127.0.0.1`, and this is localhost).

The old `test_redirect_counts_as_healthy` mocked `urlopen` *raising*
`HTTPError(302)`, which never happens for a real redirect — it's replaced
with an integration test that stands up a real `jen/httpredirect.py`
listener and a real HTTPS server with a deliberately wrong-CN
certificate.

### Also

- `ensure_venv()`: if `apt-get install python3-venv` fails (a box old
  enough to be missing it often has stale package indices too), run
  `apt-get update` and retry the install once more before giving up.
- Docs: `docs/manual-install.md` and `ARCHITECTURE.md` §6 no longer call
  the updater flatly "transactional" — it's staged and rollback-capable,
  with the shared-venv and `static/` caveats stated inline. `static/` is
  a merge copy holding user favicon uploads, so a rollback leaves the new
  release's JS/CSS against the old templates; separating release-owned
  assets from uploads is tracked with the 6.0.0 versioned-release-dir
  work.

## [5.8.2] - 2026-09-09

In-app updater hardening, from a real deployment failure. A long-running
box that had only ever upgraded via the in-app button (never a
post-5.7 `sudo ./install.sh`) never had `python3-venv` installed. Every
in-app update since the PEP-668 world hit `externally-managed-environment`
and quietly carried on against stale system packages; the 5.8.0→5.8.1
attempt then tried to build `/opt/jen/venv`, got a half-built venv with
no `pip` (interpreter present, `ensurepip` never ran), and — because the
old check only asked "does this Python run?" — handed that back to `pip`
and failed with `No module named pip`. The transaction correctly aborted
with `/opt/jen` untouched, but the box was stuck: it could not update
itself out of the problem.

### The updater now builds its own venv

- `ensure_venv()` checks for a venv with a **working `pip`**, not just a
  runnable interpreter. A half-built venv is wiped and rebuilt.
- If `python3 -m venv` fails for want of the OS package, the updater
  (already running as root) `apt-get install`s `python3-venv` /
  `python3-full` and retries once, then falls back to the system
  interpreter with a loud warning only if that also fails.
- A failed `pip install` now logs the actual `pip` output for **every**
  attempt it made, instead of a bare "pip install failed".

### Post-restart verification

- The health-check timeout after the restart went from 45s to 90s (a
  slow homelab box doing migrations + background-worker init + gunicorn
  spawn was racing it), and is now overridable with
  `[server] update_health_timeout` in `jen.config`.
- After the restart the updater byte-compiles the freshly-installed
  `/opt/jen/jen` with the venv interpreter and confirms the **running**
  process reports the expected version (via `/api/v1/health`), rolling
  back if either fails — both inside the existing rollback transaction.
  The journal now says "Confirmed: jen is running v5.8.2" or rolls back
  with the mismatch.

**If your box is stuck reporting an old version after an in-app update:**
`sudo ./install.sh --upgrade` from the 5.8.2 tarball rebuilds the venv
and gets you current; in-app updates work from there.

## [5.8.1] - 2026-09-09

Fixes for two regressions in 5.8.0 plus the deployment-transaction gaps
from that release's review.

### The venv wasn't actually being used (bare-metal)

`run.py` decided "am I already the venv interpreter?" with
`os.path.realpath(sys.executable) != os.path.realpath(...venv/bin/python)`.
On Linux a venv's `bin/python` is a symlink chain back to the base
interpreter, so **both sides resolve to `/usr/bin/pythonX.Y`**, the guard
was always false, and the re-exec never happened — `jen.service` kept
running the system interpreter. Since 5.8.0 installs dependencies only
into `/opt/jen/venv`, a **fresh bare-metal install would crash-loop**
(and an upgrade quietly ran unisolated on leftover system packages). The
guard is now `sys.prefix == /opt/jen/venv`. The updater and the
installer had the same realpath mistake in a couple of spots; fixed.

If a bare-metal install is somehow running without its venv (an older
box that never had `python3-venv`, a failed build), Jen now shows an
admin banner and the updater logs it: `sudo ./install.sh --repair`.

### Docker `.env` quoting

5.8.0 wrapped **every** generated `.env` value in quotes. Docker Compose
before 2.24 doesn't strip quotes from `env_file:` values, so
`JEN_DB_PASS='plainpass'` reached the container with the quotes and auth
failed — a regression for anyone on older Compose with an ordinary
password. Values are now emitted bare unless they actually contain a
`$`, whitespace, `#`, a quote or a backslash; the Docker path checks for
Compose ≥ 2.24. And the "reuse an existing `.env`" path now reads an
explicit `JEN_DATABASE_MODE=external|bundled` marker instead of sniffing
credentials — the old heuristic matched the empty `JEN_MYSQL_PASSWORD=''`
that external installs write and could start an unwanted MariaDB
container.

### Self-updater is closer to actually transactional

- **Any** failure from the file-swap onward now rolls back — an
  exception mid-copy, not just a failed post-restart health check (5.8.0
  left `/opt/jen` half-updated in that case).
- The rollback snapshot now includes the files an update replaces
  *outside* `/opt/jen` — `jen.service`, `/etc/sudoers.d/jen`, the updater
  script, `jen-update.service` — with a `daemon-reload` on restore. A
  bad `jen.service` previously survived the rollback.

### Also

- MFA: `_remaining_mfa_factor_count()` now fails **closed** — if it can't
  count the user's remaining factors, a required-MFA user isn't allowed
  to remove one.

## [5.8.0] - 2026-09-09

### Bare-metal Jen runs from its own venv

Jen's Python dependencies move off system site-packages — no more
`pip install --break-system-packages` — into a dedicated virtualenv at
`/opt/jen/venv`. `install.sh` builds it (`python3 -m venv`, `--upgrade`
on re-runs so an Ubuntu Python bump doesn't strand it), installs
`-r requirements.txt` into it, and pulls `python3-venv` via apt when
it's missing.

`jen.service` **deliberately stays** on `/usr/bin/python3 /opt/jen/run.py`:
`run.py` re-execs into `/opt/jen/venv/bin/python` at the very top of the
file, before its first dependency import. Doing it as a re-exec rather
than a unit-file change means the unit never has to move, an in-app
update from a pre-venv install can't leave systemd pointing at a venv
that doesn't exist yet, and a missing or broken venv (a fresh box, or an
OS upgrade that stranded it — `sudo ./install.sh --repair` rebuilds)
falls through to the system interpreter. `JEN_NO_VENV_REEXEC=1` opts
out. Docker is unchanged — the container is the isolation.

The venv is left `root:root`, byte-compiled at install time: the
`www-data` service account reads and executes it but can't write it, so
a compromised web process can't plant persistent code in a package Jen
loads on every restart. Only `install.sh` and the root self-updater
touch it.

### Transactional self-updater

`jen-update-root.py` went from *replace `/opt/jen`, then `pip`
non-fatally, then restart* — which silently shipped a half-updated app
if a release genuinely needed a new library — to a staged flow:

1. download + checksum-verify, extract to a staging directory
2. ensure `/opt/jen/venv` exists (create it if the install predates it)
3. `pip install` the **staged** `requirements.txt` into the venv — a
   failure here **aborts before any file in `/opt/jen` is touched**
4. compile + import the staged `jen/` package under the updated venv —
   a failure aborts, still nothing changed
5. snapshot the replace-wholesale parts of the install, swap the files
   in, restart
6. health-check (unit active + the HTTP port answering below 500); if
   the service doesn't come back healthy, **restore the snapshot and
   restart the previous version**

Dependencies and code are proven against each other before the switch.
The venv is still shared, so a rollback keeps the newer (floor-pinned,
forward-compatible) dependencies rather than doing a true point-in-time
revert — a genuinely atomic switch waits for versioned release
directories in a future major (see `docs/ARCHITECTURE.md` §6).

### Security & reliability — authentication

A round of fixes from an external review of 5.7.0, in the auth/recovery
paths:

- **Mandatory-MFA enrollment could be bypassed.** When MFA was required
  but a user hadn't set it up, login called `login_user()` *before*
  redirecting to the enrollment page and nothing kept that
  fully-authenticated session off the rest of the app. Login now holds
  the user in a pre-authenticated *pending* state — password verified,
  but not a Flask-Login session — reachable only by `/mfa/enroll`; the
  session is promoted to a real login only once a factor is enrolled and
  verified. `tests/test_mfa_enrollment_gate.py` is the integration guard.
- **Backup codes never worked.** They were generated and hashed as
  `XXXXXXXX-XXXXXXXX` but the challenge path stripped the dash before
  re-hashing, so no entered code could ever match. Entered codes are now
  canonicalised back to the stored format — with or without the dash,
  any case, stray spaces — so already-issued codes work. Redemption is a
  single atomic `UPDATE … WHERE … used=0` that must change exactly one
  row, so two requests can't both spend one code.
- **Password rehash-on-login race** (introduced in 5.7.0 with the scrypt
  move): the background thread did an unconditional
  `UPDATE users SET password`, which could clobber a password changed in
  the meantime. It's now synchronous and conditional on the hash that
  was just verified still being the stored one.
- **MFA lockout "time remaining"** could display ~900 minutes just after
  lockout (it divided elapsed time by 60 inside the subtraction). Fixed.
- **Failed-attempt recording** for both password and MFA moved from a
  detached thread to synchronous, so a burst of parallel requests can't
  each pass its rate-limit check before the earlier failures land.
- **Docker `.env` values are now quoted.** `install.sh` writes every
  generated value through an escaping helper, so a password containing
  `$`, `` ` ``, `#`, spaces or quotes is no longer mangled by Docker
  Compose's interpolation.
- **You can no longer remove your last authenticator** while MFA is
  mandatory for your account — that would lock the policy out on the
  next login, and gives a stolen session no route to disabling MFA.
  Add a second one first. (A superadmin MFA-reset for a locked-out user
  is a separate, deliberate path and is unaffected.)

### Portability

- **CI now runs the full suite against MySQL 8** as well as MariaDB —
  the README has always claimed both, only MariaDB was tested. It
  immediately caught one: `dashboard_prefs.widgets` was
  `TEXT NOT NULL DEFAULT '…'`, which MySQL 8 rejects (a literal default
  on a `TEXT` column; MariaDB allows it). The baseline schema wouldn't
  build on MySQL at all. It's now `VARCHAR(512)`; migration 19 converts
  existing installs.

### Documentation

- `docs/manual-install.md` — the full bare-metal install by hand (every
  path, owner, and the venv), for a distro `install.sh` doesn't know or
  a config-managed host. The stale "Method 4" stub in the install guide
  (still referencing the pre-2.6.0 `jen.py` monolith) now points at it.
- `tests/README.md` rewritten to actually map the suite.

## [5.7.0] - 2026-09-08

### Alert-channel tokens encrypted at rest

`alert_channels.config` — a JSON blob holding every notification
channel's delivery credentials (Telegram bot tokens, SMTP passwords,
Pushover user/API keys, ntfy tokens, and the Slack/Discord/webhook URLs
that themselves embed a secret) — was stored as plaintext. Any read of
that one column (a stray database export, a read replica, SQL injection,
a shared DB host) handed over working credentials for every channel. This
was the same exposure the v5.4.0 work closed for TOTP secrets, on the
last unprotected reversible-secret surface in `jen_db`.

- The whole `config` blob is now encrypted with the existing Fernet key
  (`jen/services/crypto.py`, key at `/etc/jen/mfa_key`, outside the
  database) — whole-blob rather than per-field, so a new channel type
  with new secret fields is covered automatically. The `v1:` token is
  stored as a JSON string literal so the column stays valid JSON
  (MariaDB enforces `json_valid()` on it).
- **Migration 18** wraps every existing plaintext blob on upgrade,
  idempotently. New saves encrypt at write time; every read goes through
  `alerts.get_channel_config()`, which decrypts, with a legacy-plaintext
  passthrough for any row the migration hasn't reached.
- A blob that can't be decrypted (a DB restored onto a new install
  without copying `/etc/jen/mfa_key`) makes that channel go quiet rather
  than crashing alert dispatch — the tokens must be re-entered, same as
  MFA secrets in that situation. The database-export screen now says so.

### New passwords hashed with scrypt

`hash_password()` moves from `pbkdf2:sha256:260000` to scrypt
(`scrypt:32768:8:1`, werkzeug's current default). scrypt is memory-hard —
~32 MB per hash — where pbkdf2 is not, which is what makes it meaningfully
harder to attack with GPUs or ASICs, while staying fast enough for
interactive login (~50–100 ms).

- Existing pbkdf2 hashes keep verifying and are transparently upgraded to
  scrypt on the user's next successful login — the same
  rehash-on-login path that already handled iteration-count bumps and the
  original SHA-256 → pbkdf2 move. No forced password resets.
- `needs_rehash()` now flags any pbkdf2 hash (and any scrypt hash at
  non-current cost parameters) for upgrade.

### Documentation

- **README:** new "How Jen talks to Kea" section (the three channels —
  Control Agent HTTP, the Kea database, SSH — and what each is for), and
  a "Jen compared to ISC Stork" table laying out the agentless-vs-agent,
  management-vs-monitoring, MySQL-vs-PostgreSQL tradeoffs so people can
  tell quickly which tool they actually want.
- **`CONTRIBUTING.md`** added: dev setup, the CI gates, and a candid list
  of what does and doesn't fit the project's direction.

## [5.6.1] - 2026-09-08

### Split the two monolith files (`settings.py`, `test_kea6.py`)

Pure refactor — no behavior change, no route or endpoint renamed.
Both reviews flagged these as the maintainability frontier, and the
next feature (Kea CA-less support) adds routes and fields to Settings,
which is much nicer on a split module than a 2,060-line one.

- **`jen/routes/settings.py` → `jen/routes/settings/`** (a package):
  `alerts`, `infrastructure`, `authoring`, `branding`, `security`,
  `updates`, each registering on the one `bp` so every endpoint stays
  `settings.<fn>` and every `url_for("settings.…")` resolves unchanged.
  `_parse_subnet_lines` / `_subnets_to_lines` are re-exported from the
  package root for their existing importers. Dropped one dead helper
  (`__ip_to_int`, defined and never called).
  `tests/test_settings_blueprint.py` freezes the full 48-endpoint set as
  a drift guard. Three sibling tests that locate route code by file path
  (`test_no_raw_exception_leaks`, `test_sudoers_command_matching`) now
  scan the package instead of the old single file.
- **`tests/test_kea6.py` → `tests/test_kea6_*.py`** by feature area
  (config, service toggle, leases/devices, reservations, subnets,
  search/metrics) plus `tests/test_kea_authoring.py` for the
  Kea-config-authoring flow. Shared `FakeSSHClient` helper moved to
  `tests/_kea6_helpers.py`.

## [5.6.0] - 2026-09-08

### Docker configuration unified on `.env`, plus a hygiene pass

Two more third-party reviews. No new application features; the
interesting security work already shipped in 5.4.x/5.5.0. Both flagged
the Docker install path as the one thing to fix before pointing new
users at it.

**Docker is now `.env` / `JEN_*` only.** The installer's Docker path
built a `jen.config`; the compose files used `env_file: .env` with the
config mount commented out; the README told you to edit `jen.config`.
Following any of the three documented paths left Jen unable to start.

- `install.sh --docker` now writes `.env` (not `jen.config`): the
  guided wizard for the Kea side, a generated MariaDB password for the
  bundled path, and the admin password you choose.
- `docker-compose.mysql.yml` wires the `jen` container to the
  `jen-mysql` container via `environment:` (`JEN_DB_HOST=jen-mysql`,
  `JEN_DB_PASS=${JEN_MYSQL_PASSWORD}`) — `.env` no longer carries (or
  drifts on) the bundled DB credentials, just `JEN_MYSQL_PASSWORD` once.
- `.env.example`, `README.md`, and `docs/docker.md` rewritten to match.
- New `tests/test_docker_config.py` fails CI if the pieces drift apart
  again.

**First-run admin password for Docker.** The bare-metal installer sets
an admin password during setup; the Docker path never did and its
summary still said `admin/admin`. New `JEN_INITIAL_ADMIN_PASSWORD` env
var: `init_jen_db()` seeds the `admin` account from it (with
`must_change_password=0` — the operator picked it) on first boot only,
then never reads it again. `install.sh` writes it into the Docker `.env`
and, on bare metal, `_set_admin_password()` now also clears
`must_change_password` (it was leaving bare-metal installs to force a
redundant change of a password the operator had just chosen).

### Hygiene pass: TLS floor, metrics token, CI matrix, docs reconciliation

- **gunicorn SSL path had no TLS-version floor.** It passed `--ciphers`
  but nothing pinned the minimum protocol, so the production path was
  weaker than run.py's werkzeug fallback (which sets `TLSv1_2`). New
  `jen/gunicorn_conf.py` with an `ssl_context` hook restores the
  `TLSv1_2` minimum; `run.py` always passes
  `--config python:jen.gunicorn_conf`.
- **`/metrics` token check hardened.** Constant-time comparison
  (`secrets.compare_digest`) instead of `==`; the `?token=` query-string
  form is dropped (it would land verbatim in gunicorn's access log,
  which 5.5.0 routes to stdout/journald) — Bearer header only; and the
  "not configured" 401 body no longer spells out which config keys to
  set.
- **`_build_config_from_env()`** now reads an existing `jen.config` with
  `interpolation=None`, matching `AppConfig` — a DB/API password
  containing a literal `%` no longer trips `ConfigParser`.
- **CI now tests Python 3.10 as well as 3.12** (matrix). The README
  claims 3.10+ / Ubuntu 22.04; with floor-pinned deps a future
  "latest compatible" package could drop 3.10 while CI stayed green.
- **CI uses `JEN_ROOT` instead of symlinking the checkout into
  `/opt/jen`.** The old `ln -sf` step and its "create_app() hardcodes
  the path" comment predated the `JEN_ROOT` override (5.3.3) — removing
  them proves the override actually works.
- **Dependabot** now watches `pip` (the stale note said Jen pins deps
  inline in install.sh — true until 5.4.1's `requirements.txt`), and its
  first round of bumps landed: gunicorn, cryptography, requests, authlib,
  werkzeug floors raised; `actions/setup-python` and
  `softprops/action-gh-release` pinned SHAs moved forward (fixes the
  Node 20 deprecation warning).
- **Docs reconciliation:** `ARCHITECTURE.md` §3.4 (API keys have been
  per-key subnet-scopable since migration 13, not global-only), §3.5/§6
  (the self-updater runs pip as of 5.5.0). README: MFA line no longer
  claims WebAuthn/passkey (the page says "coming soon"); Flask badge
  3.0 → 3.1+. `jen.service` description "Internet" → "Kea DHCP" to match
  the README.

### Ruff is now a CI gate

The whole codebase was run through `ruff format` + `ruff check --fix` —
one mechanical, zero-behavior-change pass (verified: bandit shows no
new findings, the full suite is green). The ~71 backlog findings
(compound one-liners, unsorted imports, one unused var, thirteen
ambiguous `l` names) are gone.

CI now runs `ruff check .` and `ruff format --check .` as a job, so new
lint or format regressions fail the build. `ruff` is pinned exact in
`requirements-dev.txt` — its formatter output drifts subtly between
releases, so an unpinned bump could fail `format --check` on a no-op;
Dependabot PRs the bump and we reformat in that same PR if needed.

## [5.5.0] - 2026-09-08

### gunicorn replaces the werkzeug dev server

Through 5.4.x, `run.py` *was* the server — `werkzeug.serving.make_server`
/ `app.run`, the Flask development server. `threaded=True` (5.3.3)
stopped one slow request from blocking every other user, but it was
still the dev server: no request timeouts, no graceful drain, unbounded
thread spawning. For something marketed as a management console that's
the first thing a skeptical network engineer dings.

**`run.py` is now a launcher, not a server.** It loads config and then
runs gunicorn (`jen.wsgi:application`):

- **No SSL:** `os.execvp` gunicorn on the HTTP port — the process is
  replaced, systemd owns gunicorn directly.
- **SSL:** gunicorn runs as a child (HTTPS, `--certfile/--keyfile`);
  `run.py` stays parent, serves the HTTP→HTTPS 301 redirect
  (`jen/httpredirect.py`, stdlib only) and forwards SIGTERM to gunicorn.
  A `systemctl restart jen` now **drains** in-flight requests
  (`--graceful-timeout 30`, `jen.service` `TimeoutStopSec=40`) instead
  of cutting them.

**`--workers 1 --threads N`** (N = `[server] threads` in jen.config,
default 8, editable in Settings → Infrastructure → Server Ports &
Performance; a restart applies it). Jen is I/O-bound (DB, Kea API, SSH),
so threads carry the concurrency and a single worker keeps the backup
scheduler and the alert loop single-process. Those were started by
`create_app()` before — which under gunicorn would have run them once
per worker. Now the factory only builds the app; `jen/wsgi.py` starts
the background workers once, in the sole worker. Multi-worker gunicorn
is deliberately not offered (it reopens "scheduler runs N times").

**Werkzeug fallback, safety-net only.** If gunicorn can't be imported or
launched (a bad dependency install, a non-Linux dev box), `run.py` logs
a CRITICAL and falls back to the old werkzeug path so the console
doesn't go dark. It is not a supported production path and says so on
every start.

**The self-updater now runs pip.** `jen-update-root.py` copied files but
never installed dependencies — so a file-only self-update to 5.5.0 would
land a `run.py` that expects gunicorn to be present. It now runs
`pip install -r /opt/jen/requirements.txt` after the file install,
non-fatally (logged on failure; the werkzeug fallback covers a missing
package until a `sudo ./install.sh --upgrade`). This closes the PENDING
"self-updater doesn't run pip" gap.

`gunicorn>=23.0.0` added to `requirements.txt`. New tests:
`test_run_launcher.py` (command-line construction, SSL/non-SSL
branching, thread clamping), `test_background.py` (the factory starts
nothing; `start_background_workers` is idempotent), and self-updater
pip-step coverage in `test_jen_update_root.py`.

## [5.4.1] - 2026-09-08

### One dependency list instead of four

The same ~14 runtime packages were pinned independently in `install.sh`,
`Dockerfile`, and both jobs of `.github/workflows/tests.yml`. They had
already drifted: `werkzeug` was pinned in the Dockerfile, missing from
`install.sh` (relying on flask to pull it), and unpinned in CI;
`cryptography` (added in 5.4.0) was pinned in two places and unpinned in
CI. The `Dockerfile` `LABEL version` had also sat at `5.3.3` through the
entire 5.4.0 release.

- **`requirements.txt`** at the repo root is now the single source of
  truth — floor-pinned (`>=`), the deliberate choice documented in
  `docs/ARCHITECTURE.md` §3.5 (a lockfile was considered and rejected
  for this project's solo-maintenance model; `pip-audit` in CI is the
  compensating control). `install.sh`, the Docker build, and both CI
  jobs now `pip install -r requirements.txt`. `requirements-dev.txt`
  adds the test/lint tooling.
- **`jinja2>=3.1.6`** and **`werkzeug>=3.1.7`** are now pinned
  explicitly rather than left as transitive flask dependencies, so a
  security floor (e.g. jinja2 3.1.6 for CVE-2025-27516) doesn't depend
  on flask happening to require it.
- **`tests/test_dependency_consistency.py`** fails CI if any consumer
  re-inlines a package pin, and if the version strings that must move
  together (`jen/__init__.py`, `install.sh`, `Dockerfile` LABEL, README
  badge, CHANGELOG) fall out of sync.
- `requirements.txt` now travels with each release and is copied to
  `/opt/jen/`. The in-app self-updater still does **not** run `pip` —
  a release that adds or raises a dependency floor needs a
  `sudo ./install.sh --upgrade`, noted in §3.5 and `PENDING`.

No runtime behavior change — this is a build/packaging refactor.

## [5.4.0] - 2026-09-08

### TOTP secrets are now encrypted at rest

`mfa_methods.secret` — the shared secret behind every enrolled
authenticator app — was stored as plaintext base32. Anyone able to read
that one column could generate valid second-factor codes for every user
and walk straight through MFA: a downloaded or misplaced database
export (Jen's own export UI includes this table), a read replica, a
compromised database account, SQL injection anywhere in the app, or a
shared database host. Backup codes, trusted-device tokens, and API keys
were already one-way sha256 hashes; the TOTP secret is the one value
Jen has to be able to read back (it recomputes the current code from it
every 30 seconds), so the fix is encryption with a key kept outside the
database, not a hash.

**How it works.** A new `jen/services/crypto.py` wraps each secret with
Fernet (AES-128-CBC + HMAC, from the `cryptography` library — already a
transitive dependency via paramiko, now pinned explicitly). Stored
values gain a `v1:` prefix so a future key rotation is a recognizable,
migratable format rather than an ambiguous blob. The key lives at
`/etc/jen/mfa_key` (0600), with the same two-candidate load-or-create
logic and `$JEN_ROOT` fallback that `_load_secret_key()` already uses
for the Flask session key — created on first use, not by the installer,
and preserved across upgrades because `/etc/jen` always is.

**Upgrade.** Migration 17 encrypts every existing plaintext secret in
place on the first restart after updating. It's idempotent (rows
already in `v1:` form are skipped) and shares one transaction with its
own version record, so a crash partway through recovers cleanly on the
next start. New enrollments encrypt at the point of insert;
`verify_totp()` decrypts on read, with a passthrough for any
still-plaintext value so nothing breaks in the window before migration
17 runs.

**Key loss fails closed.** If `/etc/jen/mfa_key` can't be read (a
database restored or migrated onto a different install without copying
the key across) `verify_totp()` skips the unreadable row and returns
false — the affected user falls back to their backup codes and an admin
can reset their MFA. A missing-and-unwritable key aborts startup during
migration rather than inventing an ephemeral one that would render
every stored secret permanently unreadable. Database exports now carry
`v1:` ciphertext instead of plaintext (an improvement — export files
were a leak vector), with the tradeoff that MFA secrets do not restore
onto a different install; this is called out in the export table
description and `docs/troubleshooting.md`.

16 tests added (`tests/test_mfa_encryption.py`): crypto round-trips and
failure modes, migration 17 (encrypt + idempotent re-run), the
enroll/verify wiring, legacy-plaintext compatibility, and the
fail-closed paths.

## [5.3.3] - 2026-09-08

### The privileged updater can now update itself, a migration gap closed, and Ruff added

Three items from a second round of third-party review, deliberately
combined into one release since two are small and well-scoped, and
the third (Ruff) touches the same broad surface without any
interaction risk between the three.

**The updater couldn't update itself.** `install_extracted_files()`
(the v5.2.6 rewrite) installs the application it updates — `jen/`,
`run.py`, `templates/`, `static/`, `jen.service`, `jen-sudoers` — but
never a new copy of `jen-update-root.py` itself, or of
`jen-update.service`. A fix shipped inside the updater would therefore
never reach a running instance via the in-app update button; only a
manual `sudo ./install.sh --upgrade` would ever pick it up, quietly
recreating the exact "self-update can't fix itself" maintenance trap
the v5.2.6 redesign exists to close for the application. Fixed with a
new `install_self_update_files()`: writes to a temp file in the same
destination directory, sets root:root ownership and the correct mode
(0700 for the script, 0644 for the service unit) on the temp file
*before* the atomic rename via `os.replace()`, then reloads systemd.
Safe to do while this exact script is the one currently running — the
interpreter already has the source read into memory before execution
began, so only the *next* invocation ever sees the new file. Added 7
regression tests, including the specific one requested: "a verified
release containing a newer root updater installs it root-owned and
non-writable by www-data." Caught two mistakes in my own first draft
of these tests before trusting them — one asserted a total call count
that didn't account for the service file getting its own separate
call, the second one checked the wrong path entirely, since ownership is
set on the temp file before the rename, not the final destination.

**Migration 15 didn't protect existing installations.** It added
`must_change_password` with `DEFAULT 0` — correct for new rows going
forward, but every row that already existed when it ran got treated as
"already fine," including an admin account still sitting on the
literal password `admin`. Only a genuinely fresh install was actually
protected. Couldn't be fixed by editing migration 15 itself — the
migration runner never re-invokes an already-applied migration, and
most currently-deployed installations already have it recorded as
applied. Added migration 16 instead: checks every unflagged user's
password against the literal string `"admin"` via `verify_password()`
(hashes are salted, so this can't be a direct hash comparison) and
retroactively flags any match, checking every user rather than just
the admin account. Verified the decision logic directly with real
password hashing against three simulated users before trusting it.

**Ruff added to the project for the first time.** A standalone
`ruff.toml` (deliberately not folded into a future `pyproject.toml` —
dependency management is a separate, larger piece of work this project
has intentionally deferred), scoped conservatively: pyflakes,
pycodestyle, import sorting, pyupgrade, and bugbear, excluding
`legacy/jen.py` (explicitly documented as dead reference code, never
imported or executed by the live application). First scan: 734
findings. Ran the safe, mechanical auto-fixes (493 of them — mostly
unused and unsorted imports) and verified the result rather than
trusting it: spot-checked the diff on `settings.py`, confirmed every
removed import was genuinely unused via direct search, and ran
pyflakes across all 62 touched files to catch anything the auto-fix
might have broken.

Manually reviewed and fixed the remainder individually rather than
applying further automation blindly: a bare `except:`; seven
`raise ...` statements inside exception handlers now explicitly chain
with `from e` (one of these had an `except ValueError:` that didn't
even bind the exception to a name — applying the mechanical fix
without checking would have introduced a `NameError`); three
genuinely-unused imports in `jen/__init__.py`, each confirmed unused
by direct search before removal, with the whole package re-verified to
still import and `create_app` still callable afterward; two imports in
the IPAM and network-discovery plugins moved to the top of their
files; three unused loop-control variables renamed per Ruff's own
convention; and two `zip()` calls given explicit `strict=` values —
these needed *opposite* answers, not the same fix twice.
`migrations.py`'s registry sanity check needs `strict=False` (the two
lists being compared are intentionally different lengths by exactly
one element; `strict=True` there would make the assertion always fail
and break the app at import time — confirmed by importing the module
after the change), while the extra-Kea-servers form handler in
`settings.py` needed `strict=True`, since it zips eight independently-
submitted form arrays that could legitimately mismatch in length under
a malformed or tampered POST — silently truncating to the shortest one
would misalign one server's fields with a different server's. That one wasn't a
mechanical fix alone: the surrounding route had no exception handling
at all, so `strict=True` on its own would have turned a length
mismatch into an uncaught `ValueError` and a raw 500. Added a
try/except around it with a clean error message instead. Directly
verified both the normal (matched-length) and the new protective
(mismatched-length) cases.

**Deliberately deferred, not silently decided:** 69 remaining findings
are purely stylistic — compound one-line statements (`try: x` /
`except: y` on one line) and single-letter ambiguous variable names.
Fixing these by hand wasn't the right use of manual review time, and
running Ruff's full formatter would produce a whole-codebase diff
(quote-style and spacing changes across thousands of lines) large
enough to swamp the two substantive fixes in this same release. Left
as a follow-up decision rather than made unilaterally.

Bandit's finding count dropped from 141 to 131 as a side effect of
this cleanup, not a suppressed check: several of the files touched had
a genuinely-unused `import subprocess` or `import threading` that
bandit flags on the import statement itself regardless of whether it's
used, and removing genuinely dead code removed those specific
findings along with it. Confirmed directly rather than assumed.

### A second round of review — two independent reviewers, real convergence

A second third-party review (independent of the one above) surfaced
six more items, several of which the first review's author also
flagged independently — two different reviewers arriving at the same
conclusions without coordinating is a stronger signal than either
alone.

**The global exception handler leaked raw exception text — the most
important item here.** `jen/__init__.py`'s catch-all
`@app.errorhandler(Exception)` interpolated the raw exception directly
into the user-facing error page:
`message=f"An error occurred: {e}"`. This is a real gap in the v5.2.14
"stop leaking exceptions" work: that release fixed dozens of
individual per-route `except Exception as e:` blocks, but never
touched this single global handler, which catches literally anything
unhandled anywhere in the app. Fixed to use a generic message —
matching the 404 and explicit-500 handlers immediately above it in the
same file, which were already doing this correctly — while the full
traceback still goes to the server log via the existing
`logger.exception()` call. Nothing about debugging capability changed,
only what reaches the browser.

The regression scanner from v5.2.14
(`tests/test_no_raw_exception_leaks.py`) had two gaps that let this
through: it only scanned `jen/routes/*.py`, never `jen/__init__.py` or
anything else in the package, since the bug it was designed around was
route-shaped; and its pattern list covered `flash()`/`jsonify()`/
`api_error()` calls specifically, never a bare `message=f"...{e}"`
keyword argument. Both fixed — the scanner now covers the whole `jen/`
package recursively, and the pattern list catches this shape too.
Verified the fix has real teeth the same way the original scanner was
verified: planted the exact bug that just shipped in a throwaway file
and confirmed the widened scanner catches it. The wider scan also
turned up one more real instance in `jen/routes/ddns.py` that the
original, narrower scanner had also missed.

**Werkzeug's dev server had no threading.** `run.py`'s `make_server()`
calls (both the HTTPS server and the HTTP-redirect server) and the
HTTP-only `app.run()` fallback all defaulted to handling exactly one
request at a time, globally, across every user of the app — a slow
SSH-backed config apply or a slow Kea API call blocked every single
concurrent request, including basic page loads, until it finished.
Added `threaded=True` to all three. This is not a substitute for a
real production WSGI server (gunicorn) — that's a larger, deliberate
migration queued as its own next piece of work, since it needs to
solve a real problem first: the background alert-checking thread
currently starts once, in the one process `run.py` runs; naively
adding multiple gunicorn worker *processes* would start it once per
worker, producing duplicate alerts for every single lease event. This
fix closes the acute, immediate symptom (the app appearing to hang
under even light concurrent use) without taking on that migration yet.

**Hardcoded `/opt/jen` path removed.** `jen/__init__.py`'s Flask app
factory passed `static_folder="/opt/jen/static"` and
`template_folder="/opt/jen/templates"` as literal strings, which made
a local clone-and-run hostile — nothing under `/opt/jen` exists outside
a real install — and forced CI to symlink the checkout into place to
work around it. Introduced a single `JEN_ROOT` constant in
`extensions.py`, defaulting to `/opt/jen` (so every existing production
install's behavior is completely unchanged — verified the default
resolves to the exact original hardcoded values), overridable via the
`JEN_ROOT` environment variable for local development. Every
`/opt/jen`-rooted path in the active application (`STATIC_DIR`,
`TEMPLATE_DIR`, `FAVICON_PATH`, `PLUGIN_DIR`, and several more) now derives
from it instead of repeating the literal path. `install.sh` and
`jen-update-root.py` deliberately keep their own hardcoded references
— those manage real production installs, which is a different concern
from "can this be run locally for development."

**Plugin installation gained checksum verification.** Mirrors the same
principle already applied to the self-updater in v5.2.6: HTTPS-only,
manifest ID matching, and zip-slip-safe extraction were already
present, but nothing verified the downloaded plugin zip's integrity
against anything published alongside it — a compromised
`registry.json` or a compromised plugin repository could serve
arbitrary code, executed as `www-data`, plus whatever `db_migrations`
the manifest declares. Deliberately *not* fail-closed on a missing
checksum, unlike the self-updater: the two plugins that exist today
(network-discovery, ipam) don't have one in the registry yet, and
there's no way to manufacture a trustworthy hash for zip files hosted
in separate repositories without a verified, out-of-band copy of them
— computing one from what this function just downloaded would be
circular and add no real security. A registry entry *with* a `sha256`
field that doesn't match is a hard failure; one *without* the field
logs a warning and installs anyway, as a visible, deliberate transition
state rather than a silent gap. Verified all three cases directly —
matching, mismatched, and missing. **Existing plugin maintainers: real
`sha256` values need adding to `plugins/registry.json` the next time
either plugin is released, computed against the actual current
`plugin.zip` — this can't be generated after the fact by anyone who
doesn't already have a verified-good copy.**

**`/metrics` now defaults to closed.** Previously, no configuration at
all meant the endpoint was fully open — deliberate, documented
behavior ("unauthenticated by design for scraper compatibility"), not
an oversight, but backwards from a secure-by-default posture even
though the data exposed is limited to aggregate counts, never
individual MACs, IPs, or hostnames. **This is a breaking change**: set
either `metrics_token` (recommended — token-protected access) or the
new `metrics_open = true` (restores the old fully-open behavior, for
anyone who's already decided that tradeoff is fine given their network
setup) in `jen.config`'s `[server]` section. With neither set,
`/metrics` now returns 401. Updated `docs/admin-guide.md`, which had
also drifted to claim the wrong config section name (`[jen]` instead of
the actual `[server]`) on top of describing the old default. Also
added a proper Settings UI for this (Settings → Infrastructure →
Prometheus Metrics — token field with a "Generate" button, plus an
"Allow open access" checkbox), rather than requiring a config-file
edit for something this project has consistently kept
UI-driven. No restart needed, unlike the ports card right above it in
the same page — `extensions.cfg` is read fresh on every `/metrics`
request, so the setting takes effect on the very next scrape.

**`CHANGELOG.md` trimmed from ~330KB to ~100KB.** It had become an
audit log rather than a changelog — every release since v1.0.0, all in
one file, 223 entries. Moved everything before the 5.x series (182
entries, v4.4.24 and earlier) into
`docs/release-history/CHANGELOG-archive-pre-5.0.md`. Nothing deleted,
only relocated — did this programmatically rather than by hand given
the file's size, and verified the split reconstructs the original file
byte-for-byte before writing anything, then separately verified entry
counts on both sides and spot-checked specific entries for content
integrity. The in-app "What's New" viewer only ever shows the 5 most
recent entries regardless, so this has no effect on it.

### Test fixes caught by CI before this ever got tagged

Since this release was never actually pushed or tagged, CI on the
first attempt at it caught real mistakes worth being honest about
rather than quietly folding away: four of the new updater self-update
tests either called the real `systemctl daemon-reload` (unmocked,
which fails outside a real systemd environment) or referenced a
destination directory that was never created with `.mkdir()` first —
both classes of mistake I'd actually already caught and fixed once in
ad-hoc scratch testing while writing these tests, but didn't correctly
carry into every corresponding formal test method. Separately, three
tests in `test_kea6.py`'s own Prometheus v6 metrics suite broke
outright from the `/metrics` default-closed change, and two more in
that same class were passing for the wrong reason — asserting specific
text was *absent*, which is trivially true of a 401 page too, not a
meaningful confirmation of what they claimed to test. All were missed
because the search for `/metrics` usages when making that change only
covered `test_dashboard.py`; a repo-wide search afterward found this
second file. All nine now fixed and individually re-verified directly
before repackaging, not just re-run and trusted.

A second CI run, against the same still-untagged release, caught one
more: the new `TestMetricsSettings` class assumed each test could
rely on a predictable starting state — "default closed," or "whatever
the previous test in file order left behind." `jen.config` is a real
file on disk, not reset between individual tests the way the database
fixture is, so a write from one test genuinely persists into the
next. `test_short_token_rejected` expected `/metrics` to still be
closed after its own (correctly rejected) short token, but the
previous test in file order had left `metrics_open=true` behind, so
the endpoint was actually open — an assertion of 401 got a 200
instead. Fixed by having every test in the class explicitly establish
its own starting state via a setup call first, rather than assuming
one; verified by simulating the exact five-test sequence against the
real route logic both before and after the fix, reproducing the
identical 200-instead-of-401 failure from CI on the unfixed version
before confirming the fixed version resolves it.

## [5.3.2] - 2026-09-08

### Rebrand follow-up: About page missed, dedicated navbar asset

Two gaps from v5.3.0's rebrand, both reported directly after checking
the deployed app rather than caught beforehand.

**The About page still showed the old branding** — a CSS gradient-text
"Jen" heading, the exact same pattern already replaced on the login
and MFA verification pages in v5.3.0, just missed there. Confirmed via
a repo-wide search for the specific gradient CSS this time, not just
the handful of templates checked in the original pass — login.html and
mfa_challenge.html were already clean; about.html was the only
remaining instance. Replaced with the same wide wordmark image used
elsewhere.

**Navbar logo replaced with a dedicated, hand-tuned asset.** v5.3.0
used the same wide wordmark image everywhere, relying on CSS to scale
it down to navbar size (28px tall). A purpose-built 99×32 export,
tuned specifically for legibility at that exact small size, now ships
instead — `static/icons/jen-logo-navbar.png`. The navbar's CSS height
now matches this asset's native size (32px, up from 28px).

No application behavior changed — this release is template and asset
content only, matching the scope of v5.3.0 itself.

## [5.3.1] - 2026-09-08

### Fix CI failure carried over from 5.2.14 (also present in 5.3.0)

Three tests in `tests/test_no_raw_exception_leaks.py` failed —
present in 5.2.14's own CI run, and still present in 5.3.0 since that
release never touched this test file or the routes it covers.

**Root cause, found by actually reading the failure rather than
re-running and hoping:** `jen.__init__.load_user()` (Flask-Login's own
per-request user-loading callback) does a *local*, per-call `from
jen.models.db import jen_db` — meaning it always resolves whatever the
*current* attribute on the `jen.models.db` module is, not a reference
captured once at import time. Three of this file's tests patched
`jen.routes.X.__db.jen_db` to simulate one route's own database
failure — but for any route module that imports the db layer as
`import jen.models.db as __db` (as opposed to `api.py`'s `from
jen.models.db import jen_db`, which creates an independent local
name), `__db.jen_db` **is** `jen.models.db.jen_db`, not a copy. Patching
it broke authentication itself for the duration of the mock:
`load_user()` also calls `jen_db()` on every request, before the route
body ever runs, so every request in those three tests appeared
unauthenticated and got redirected to login (302) — the route's own
exception-handling was never actually reached or exercised at all.

**A second, distinct bug found while fixing the first:** the
dashboard-stats test mocked `jen_db()`, but `api_stats()` actually
calls `__db.kea_db()` in its own logic — confirmed by reading the
route directly. That test's mock was never touching the code path it
claimed to test; the assertion would have passed regardless of whether
the underlying exception-hiding fix (from v5.2.14) worked at all. Fixed
by mocking the function the route actually calls, which also needed
none of the load_user() workaround below, since `kea_db()` is never
touched by `load_user()`.

**The fix** for the remaining two: a `side_effect` wrapper that walks the
*entire* call stack (not just the immediate caller) looking for a
frame named `load_user`, delegating to the real function when found so
authentication proceeds normally, and raising the test's exception for
any call that isn't. Walking the full stack rather than checking one level up
was necessary because `unittest.mock`'s own call machinery
(`__call__` → `_mock_call` → `_execute_mock_call` → the side_effect)
introduces several frames of its own — an initial version of this fix
checked only the immediate caller and never actually matched
`load_user` when run through a real `patch(..., side_effect=...)`,
only when called directly in isolation. Verified the corrected version
through actual `unittest.mock.patch` machinery, not just a bare
function call, before trusting it — confirming `load_user()` gets the
real result while a simulated route handler still raises.

No application behavior changed; this is a test-only fix.

## [5.3.0] - 2026-09-08

### Rebrand — new logo across the entire app

Jen's first real visual identity: a wordmark plus a standalone router-
icon mark, replacing the plain-text "Jen" and generic default icons
used everywhere until now.

**A design problem found before it shipped:** the full wordmark, which
looks good at normal sizes, was tested directly at actual favicon size
(16×16, 32×32) and turned out nearly illegible — just a green smudge,
not a recognizable mark. Rather than ship that, the red router icon
(with its radiating signal lines) was isolated from the wordmark via
color-based pixel analysis and confirmed legible at 16×16 through
direct visual inspection. App icons now consistently use this
standalone mark; the full wordmark is reserved for wide contexts
where there's room to show it properly.

**Assets replaced**, all generated from the source artwork rather than
hand-drawn: `favicon.ico` (a genuine multi-resolution ICO — verified
by parsing its byte structure directly, not just trusting the save
call, since an earlier attempt silently produced a single-size file),
`icon-192.png`, `icon-512.png`, `apple-touch-icon.png` — all using the
icon-only mark on a dark background matching the PWA manifest's own
declared `background_color` (`#0d0d0d`, chosen to match Jen's overall
dark UI theme rather than the older teal accent color). A new
`jen-logo-wide.png` (transparent background, full wordmark, trimmed to
its actual content and resized to a sensible file size) is used for
the nav bar, login page, and MFA verification page.

**Where it now appears:**
- Nav bar — this is now the default logo shown to everyone, not
  hidden behind the existing "upload a custom nav logo" admin setting.
  That setting is untouched and still works exactly as before; it now
  overrides this new default instead of overriding plain text.
- Login page and MFA verification page — both previously showed a CSS
  gradient-text "Jen" wordmark; both now show the real logo image.
- Browser tab icon, PWA home-screen icon, iOS "Add to Home Screen"
  icon — all updated to the new mark.
- README header, using the same wide wordmark asset.

No application behavior changed — this release is asset and template
content only. Verified every touched template still renders correctly
after the edits, and confirmed the PWA manifest's icon references
still resolve to real files on disk with no path or structural changes
needed.

## [5.2.14] - 2026-09-08

### SECURITY: stop leaking raw exception text across the app

Final finding from the third-party security review that also produced
v5.2.6, v5.2.7, v5.2.10, and v5.2.12: raw Python exception text —
potentially including internal file paths, database schema details,
or connection info — was shown directly to users and API clients in
roughly 60 places across 14 route files, including several introduced
in this project's own 5.2.2 bulk-action work.

**Rule applied throughout:** fix anything wrapping a database or
file-system operation, since the exception text there can reveal
internal implementation details that are actionable for nobody except
someone probing the app. Leave alone anything that's a deliberate,
already-constructed message about the user's own submitted input (a
form-validation error), or an error communicating with infrastructure
the admin themselves configured — an SSH target, a webhook/Discord/
ntfy/Telegram integration. That text is the actionable diagnostic an
admin managing their own gear actually needs; hiding it behind "check
server logs" would make the app measurably less useful without
addressing any real security concern.

Fixed: `database.py`, `devices.py`, `leases.py`, `dashboard.py`,
`mfa_routes.py`, `plugins.py` (fixed at the shared `fetch_registry()`
source rather than patching each caller separately), `reports.py`,
`reservations.py`, `search.py`, `servers.py`, `subnets.py`, `users.py`,
`settings.py`, and the REST API v1 endpoints in `api.py` (separate
from the API-key management routes already fixed in v5.2.10).

Deliberately left alone, with the specific reason documented in each
case: `parse_import_file()`'s message about a malformed uploaded file,
`normalize_duid()`'s validation error about a submitted DUID, a
`configparser` error parsing an admin's own submitted subnet textarea,
and roughly ten SSH/webhook/Telegram cases where the error text is
about infrastructure the admin configured themselves.

Caught and fixed a real mistake in this exact release before it
shipped: one edit accidentally dropped a line while restructuring an
exception handler in `api.py`, leaving an unclosed dict literal — a
genuine syntax error. Found immediately via `ast.parse()`, and rather
than trusting the one-line fix, re-verified every remaining function in
that file individually, ran a full codebase-wide AST sweep, and spot-
checked several of the more complex multi-line edits from earlier in
this same pass.

Added `tests/test_no_raw_exception_leaks.py`: a regression scanner
(same approach as v5.2.9's sudoers-matching test) that greps every
route file for the leak pattern and fails on anything not in an
explicit, individually-justified allowlist, plus spot-check tests
across a representative sample of files that mock the database layer
to raise a distinctively-marked exception and confirm that marker
never reaches the response. Verified the scanner has real teeth, not
just coincidental passing, by planting a fake leak in a throwaway file
and confirming it's caught.

## [5.2.13] - 2026-09-08

### Fix CI failure in 5.2.12's test suite

`tests/test_small_hardening_fixes.py` failed to even collect in CI:
`ModuleNotFoundError: No module named 'yaml'`.

**Cause:** the Docker healthcheck tests in that file used `import yaml`
(PyYAML) to parse `docker-compose.yml`. PyYAML isn't an actual
dependency of this project anywhere — `install.sh` never installs it,
nothing else in the codebase imports it — it only happened to be
present in the environment the test was originally written and
checked in, which is exactly why the gap wasn't caught before the
tests reached CI.

**Fix:** removed the PyYAML dependency entirely, applying the same
discipline already used for `jen/services/changelog.py` — don't reach
for a general-purpose parsing library for a narrow, well-known, fully
self-authored format. The specific line these tests need (`test:
["CMD-SHELL", "..."]`) is a single-line YAML flow sequence, which is
also valid JSON, so a targeted regex isolates it and the stdlib `json`
module parses it directly. The regex is anchored on the actual
`CMD-SHELL` content rather than a generic `test:` match, so it doesn't
accidentally pick up the separate MariaDB healthcheck present in
`docker-compose.mysql.yml`, which uses plain `CMD`.

Verified properly this time, not just re-run: uninstalled PyYAML from
the development environment entirely (not just avoided calling it) and
confirmed both that `pytest --collect-only` succeeds — the exact
failure mode from the CI log — and that the corrected parsing logic
still returns the right values from both compose files.

No application behavior changed; this is a test-only fix.

## [5.2.12] - 2026-09-08

### Two small hardening fixes: trusted-device cookie, Docker healthcheck

Fourth and fifth findings from the same third-party security review
that produced v5.2.6, v5.2.7, and v5.2.10 — bundled together since
both are small, single-file, mechanical changes with no relationship
between them and no interaction risk.

**`jen_trusted` cookie missing `Secure`.** This cookie is a long-lived
MFA bypass token (up to 10 years for "remember this device forever").
Unlike the main session cookie, which is marked `Secure` whenever SSL
is configured, this one had no `secure` flag at all — a browser could
send this specific token over plain HTTP even on an instance with
HTTPS configured, before any HTTP→HTTPS redirect takes effect. Fixed
across all four call sites (two duplicated code paths — backup-code
verification and TOTP verification — each with a "forever" and an
"N days" branch), using the same `ssl_configured()` condition the
session cookie already uses. Also removed a stale, incorrect comment
next to one of the call sites ("No max_age = session-less persistent
cookie" — the code has always explicitly set a 10-year `max_age`;
the comment was simply wrong).

**Docker Compose healthcheck used `CMD` (exec form) with `||`.**
`CMD` does not invoke a shell, so `||` was never treated as shell OR
logic — it was passed to `curl` as a literal, meaningless argument.
Verified this directly rather than assuming: ran the exact broken
argv as a single non-shell process and found curl's own handling of
multiple positional URL arguments happened to mask the bug in some
cases (occasionally still reaching a later URL in the list by
accident), which is worth being precise about — it was never the
intended "try HTTP, fall back to HTTPS" logic actually running, just
an unreliable side effect of how curl parses extra arguments. Fixed by
switching to `CMD-SHELL`, which explicitly invokes `/bin/sh -c`, in
both `docker-compose.yml` and `docker-compose.mysql.yml` (which
maintain this same healthcheck independently).

Added `tests/test_small_hardening_fixes.py`. For the cookie fix,
verified via direct source inspection that all four call sites include
the flag, correctly conditioned on `ssl_configured()` rather than
hardcoded — full HTTP-level testing would require a real enrolled TOTP
secret and a live-generated code just to reach one `set_cookie()`
call. For the healthcheck fix, went further than checking the YAML
text: spun up a real local HTTP server and ran the actual shell
command Docker would run, confirming it genuinely falls through to the
working fallback target when the first is unreachable — with a server
log line proving the fallback request was actually received, not just
that the exit code happened to be zero.

## [5.2.11] - 2026-09-08

### Fix CI failure in 5.2.10's test suite

`tests/test_api_key_authorization.py::TestLimitParameterFloor::test_zero_limit_does_not_crash`
failed in CI — a bug in the test's own fixture data, not the `limit`
floor logic it was checking.

**Cause:** `TestLimitParameterFloor`'s helper for inserting a valid API
key built the raw key from a fixed literal string, so every call
within that test class produced the exact same SHA-256 hash.
`api_keys.key_hash` has a `UNIQUE` constraint, so the second test to
call the helper failed with a duplicate-key `IntegrityError` before
the actual `limit`-clamping code under test ever ran.

**Fix:** each call now generates its own genuinely random raw key via
`secrets.token_hex()`, matching how real API keys are actually
generated elsewhere in the app. Verified directly — ran the fixed
helper's key-generation logic twice in sequence and confirmed the two
resulting hashes are always distinct, rather than just re-running the
suite and hoping.

While reviewing this, checked the rest of the same test file for the
identical class of mistake — every API-key-name and admin-username
value used across the file's remaining ~15 test methods was confirmed
genuinely unique, so this was an isolated case, not a symptom of a
wider pattern in that file.

No application behavior changed; this is a test-only fix.

## [5.2.10] - 2026-09-08

### SECURITY: API key authorization scope, plus three related fixes in the same file

Third fix from the same third-party security review that produced
v5.2.6 and v5.2.7.

**The finding:** the API key listing query loaded every key regardless
of who created it, and the revoke/delete routes checked only
`role in (superadmin, admin)` — no ownership check, no scope check. A
subnet-restricted plain admin could view metadata for, revoke, or
delete a superadmin's unrestricted API key just by knowing or guessing
its (small, sequential) id.

**Fix:** a plain admin now only ever sees, and can only ever act on,
API keys they created themselves. Superadmins continue to see and
manage everything, consistent with how superadmin access already
works everywhere else in the app. The revoke and delete routes give
the same generic "API key not found" message whether a key genuinely
doesn't exist or exists but isn't the caller's — distinguishing the
two would let someone confirm a specific key id exists even though
they can't act on it either way. Added a brief note to the API Keys
page itself for plain admins, since this is a real, visible behavior
change worth surfacing rather than a silent restriction.

**Bundled into the same pass**, since all three touch this exact file
and two of them are the exact lines being rewritten for the
authorization fix anyway:

- **Raw exception leaks** in the API key listing, create, revoke, and
  delete routes — all four previously did `flash(f"Error: {e}")`,
  putting raw exception text (potentially including schema details,
  connection info, or credentials) directly in front of the user. Now
  logged server-side with a generic message shown instead.
- **`limit` parameter floor** — the REST API's `limit` query parameter
  was capped at 1000 but had no lower bound, so `?limit=-1` reached
  MySQL as a literal negative `LIMIT`, which MySQL rejects outright
  rather than clamping. Now `max(1, min(value, 1000))`.
- **`last_used` write throttling** — `_api_auth()` wrote `last_used`
  on every single authenticated API request, unconditionally. Now
  throttled to once per 5-minute window via a single conditional
  `UPDATE ... WHERE last_used IS NULL OR last_used < NOW() - INTERVAL
  5 MINUTE` — atomic, one round trip, no separate SELECT-then-maybe-
  UPDATE that could race with itself under concurrent requests.

Added `tests/test_api_key_authorization.py` covering all of the above
— including a test that specifically reproduces the reported
vulnerability (a restricted admin attempting to revoke an
unrestricted key created by a second admin) and confirms the key
remains untouched, and DB-level tests proving the throttling SQL
correctly distinguishes "never used," "still within the window," and
"window has passed" cases.

## [5.2.9] - 2026-09-08

### Fix self-update being completely broken since v5.2.6

**Impact:** every self-update attempt has failed on every instance
running v5.2.6, v5.2.7, or v5.2.8 — not a transitional issue affecting
one upgrade, a permanent break in the feature until this fix is
applied. Reported as "Could not start the update" in the UI.

**Cause:** the v5.2.6 security rewrite's sudoers rule authorized
`/usr/bin/systemctl start jen-update.service`, but the actual code
invoked `/usr/bin/systemctl start --no-block jen-update.service` — an
extra `--no-block` flag added for a real reason (without it, the
triggering call blocks waiting for the update service to fully
complete, including its own final `systemctl restart jen` step, which
kills the exact Flask worker process that's blocked waiting) but never
reflected in the sudoers rule authorizing it. `sudo` matches commands
literally, argument-by-argument — a rule with no wildcards (deliberate,
since a wildcard here would reopen exactly the attacker-controllable-
input gap the v5.2.6 rewrite exists to close) must match byte-for-byte,
and this one didn't. Every attempt was rejected with a sudo permission
denial before ever reaching the update logic.

**Fix:** the sudoers rule now authorizes the exact command the code
actually invokes, `--no-block` included.

Added `tests/test_sudoers_command_matching.py` — parses `jen-sudoers`
and cross-checks every sudo-invoking `subprocess.run()` call in
`jen/routes/settings.py` against it via AST, failing if any invoked
command doesn't exactly match something authorized. Verified this test
actually has teeth, not just coincidental passing: ran it against the
original broken sudoers content and confirmed it correctly flags the
exact mismatch that shipped. This class of bug — an update to one side
of a two-file contract (code and the sudoers rule authorizing it)
without a matching update to the second — is now checked automatically instead of
depending on remembering to keep them in sync by hand.

**⚠️ Because self-update is what's broken, self-update cannot fix
itself.** Use the manual upgrade path for this release, with real
administrator access:

```
cd ~/jen
sudo ./install.sh --upgrade
```

This installs the corrected `jen-sudoers` file directly. After this
one update, the in-app "Update Now" button works correctly again for
every release going forward.

## [5.2.8] - 2026-09-08

### Fix CI failure in 5.2.7's test suite

Two failures in `tests/test_password_change_enforcement.py`, both bugs
in the tests rather than the application logic they were checking —
same category as the 5.2.4 fix, but for this feature's own test suite.

**`test_rejects_reusing_the_literal_default` failed:**
`force_password_change()` checked password length before checking for
the literal string `"admin"`. Since `"admin"` is only 5 characters,
the generic "must be at least 8 characters" error always fired first,
and the dedicated "not the default" check
could never actually run for the one input it exists to catch. The
security outcome was already correct either way (`"admin"` was always
rejected), but the specific, more useful error message was
unreachable. Fixed by reordering: the specific check now runs before
the generic length check.

**`test_change_password_route_clears_flag_too` failed:**
this test assumed the general `/users/change-password` route would
still work while `must_change_password` is set and clear the flag.
It doesn't — the enforcement middleware's allowlist only permits
`/force-password-change` and `/logout`, by design, since the entire
point of this feature is that the rest of the application (including
this alternate password-change route) is genuinely unavailable until
the dedicated screen is used. The test's premise was wrong, not the
middleware. Replaced it with two tests: one confirming
`/users/change-password` is correctly blocked and redirected while the
flag is set, and one verifying — via direct source inspection rather
than a fragile HTTP-level test — that `change_password()`'s own UPDATE
statement still clears the flag as a defense-in-depth measure, in case
a future change to the allowlist ever makes that route reachable
during enforcement.

No application behavior changed beyond the validation-order fix in
`force_password_change()`, which only affects which error message is
shown for one specific rejected input — the actual set of passwords
accepted or rejected is unchanged.

## [5.2.7] - 2026-09-08

### SECURITY: enforce a password change on the default admin credential

Second fix from the same third-party security review that produced
v5.2.6. A fresh install seeds an `admin`/`admin` superadmin account
with nothing enforcing that the obvious default ever actually gets
changed — the README says to change it immediately, but that was
advisory only, never enforced anywhere in the application. Given Jen
manages real DHCP infrastructure, a forgotten default credential has a
much larger blast radius than the same oversight elsewhere.

**Fix:** new `users.must_change_password` column, set on the default
admin seed and on any newly-created user account (an admin setting a
new user's initial password is the same category of concern as
the default seed itself). A new `before_request` hook makes the rest
of the application genuinely unavailable while this flag is set —
every authenticated request redirects to a forced password-change
screen — rather than just documenting that the password should be
changed. The new screen deliberately doesn't re-verify the current
password (reaching it at all already proves the user knows it — they
just logged in) and explicitly rejects setting the new password back
to `admin` or to the account's own username, closing the obvious
"change it right back" loophole.

Traced the session-cache plumbing carefully rather than assuming:
`load_user()`'s fast and slow paths both needed updating, and the
login route in `auth.py` turned out to independently build its own
session-cache dict in two separate places (a detail only found by
checking). The existing `change_password()` route already clears the
session cache on a successful change, which meant this flag correctly
propagates without needing any new cache-invalidation logic of its
own.

Added `tests/test_password_change_enforcement.py` covering the seed
and creation paths, the enforcement middleware (including that it
doesn't interfere with an in-progress MFA enrollment/verification
flow), and the new route's validation — verified the actual SQL and
validation logic directly via source inspection against the real
functions, since a fresh, all-migrations-applied test database isn't
available in every environment this was developed in.

## [5.2.6] - 2026-09-08

### SECURITY: root privilege escalation via the self-update sudoers rule

**This is the most important fix shipped in this project to date.**
Following a third-party security review, the self-updater's privilege
model has been redesigned.

**The vulnerability:** the sudoers file granted `www-data` (the Jen
web process) passwordless root access to run
`/bin/bash /tmp/jen_update_install.sh`. That exact file was written by
`www-data` itself, as part of every normal update. Since `/tmp` is
world-writable and `www-data` is the exact account permitted to write
that exact path, the real security boundary was: **gain any code
execution as `www-data` → write that file yourself → `sudo` it → root.**
Every checksum/signature validation the old `self_update()` route
performed was irrelevant to this path, because an attacker never
needed to go through that route at all — the update button's own
checks are not a barrier if you can just create the file the sudo rule
already trusts.

**The fix** moves the entire download → verify → extract → install
pipeline out of the Flask app and into a new standalone script,
`jen-update-root.py`:
- Lives outside `/opt/jen` entirely, so `install.sh`'s own
  `chown -R www-data:www-data` on the install directory can never
  re-expose it
- Owned `root:root`, mode `0700` — `www-data` cannot read or modify it
- Takes **zero arguments and accepts no input from `www-data` at all**
  — it always re-derives "the current latest release" from GitHub
  itself, independently, in the trusted execution context
- Reachable only via `sudo systemctl start jen-update.service` — a
  command with no parameters, mirroring the already-safe
  `sudo systemctl restart jen` pattern used elsewhere in this project

The practical result: even a fully-compromised `www-data` account can
now only ever trigger "install whatever GitHub currently publishes as
the latest jen-kea release" — nothing else. It cannot inject arbitrary
file content or arbitrary commands into the root execution context,
because nothing it controls ever reaches the privileged script as input.

**Also fixed in the same rewrite** (a separate issue from the same
review): the old code proceeded with an *unverified* update if a
checksum file was missing, had no matching entry, or failed to parse —
logging a warning and continuing anyway. `jen-update-root.py` fails
closed in all of those cases: no valid checksum match, no install,
full stop.

`self_update()` in `jen/routes/settings.py` is reduced from roughly
290 lines to about 70. It no longer downloads, verifies, extracts, or
copies anything — it only optionally backs up the database (unchanged
— that's Jen backing up its own data with credentials it already has,
not part of the privilege boundary) and triggers the hardened service.

**⚠️ Important — a one-time manual step is required for this specific
upgrade, for any instance whose primary deployment path is the in-app
"Update Now" button:**

Self-update always runs using the code already on disk *before* the
update runs. That means clicking "Update Now" to reach this version
will still execute the *old*, vulnerable copy logic one last time —
which has no way of knowing to install the new root-owned script or
the new systemd unit, since neither existed in any prior release. For
this one release only, run the manual upgrade path instead, with real
administrator access:

```
sudo ./install.sh --upgrade
```

This correctly installs `jen-update-root.py` and `jen-update.service`
alongside everything else. After this one transition, the in-app
"Update Now" button works normally — and correctly — for every release
after this one.

**Frontend note:** the update-progress overlay's polling logic
previously received the exact target version back from the server in
the post-update redirect (`?updated=X.Y.Z`) to know what to wait for.
The new route can't supply that anymore, since resolving "latest" now
happens entirely inside the privileged script. The redirect is now a
simple `?updating=1` flag, and the target version for display/
comparison is carried across the page reload via `sessionStorage`
instead (set right before the form submits, read back on page load).
If that value is ever unavailable, the polling logic falls back to
"Jen responded at all" as its completion signal rather than getting
permanently stuck waiting for an exact match it can't make.

Added `tests/test_jen_update_root.py` (checksum verification and file
installation, run directly against real temporary directories rather
than mocked shell-script text matching) and completely rewrote
`tests/test_self_update.py`, since every previous test in that file
verified the old route's now-removed download/copy pipeline. The new
tests confirm the route never writes to `/tmp/jen_update_install.sh`
again, never calls `requests` or `tarfile` itself, and only ever
triggers the hardened service.

## [5.2.5] - 2026-09-08

### The actual root cause of "What's New" showing old releases

v5.2.3 fixed a real bug in `parse_changelog()`'s sort order, but it
wasn't the actual cause of what was reported: "What's New" continued
showing an old 3.x-series release as the newest entry even after that
fix shipped. The real cause is more fundamental: **CHANGELOG.md was
never included in either deployment path's file list at all** — not
`self_update()`, not `install.sh`. Both treat it as source-repo
material (like docs/ or tests/), not part of "the running install," so
it has never been refreshed by any automated update, on any release,
ever. Any instance's `CHANGELOG.md` has been frozen since whichever
version was first manually installed — completely independent of the
actual application code being correctly updated release after release.

This is the **third** time this exact category of bug has hit this
project: `run.py` itself was missing from self-update's copy list
until v4.4.16; vendored static assets (`chart.umd.min.js`,
`htmx.min.js`) were missing until v5.1.6/v5.1.8; now `CHANGELOG.md`,
for the identical underlying reason — a file the running app actually
reads, living outside the `jen/`/`templates/`/`static/` scope both
deployment paths treat as "the app."

**Fixed** by adding `CHANGELOG.md` to both `install.sh` and
`self_update()`'s copy lists. Added `TestSelfUpdateCopiesChangelog` to
`tests/test_self_update.py`, matching the existing convention from the
`run.py` and static-asset fixes — capturing the real generated helper
script and asserting the actual `cp` command is present, not just that
some code path was reached.

**Important — this fix has the same bootstrapping limitation as every
prior fix to `self_update()` itself:** self-update runs using the code
*already on disk* before the update runs. Updating to this version via
the in-app "Update Now" button updates the application code (including
the fixed `self_update()` function itself) correctly, but that
specific update cycle is still driven by the *old*, un-fixed copy
logic — so `CHANGELOG.md` will not actually refresh until the *next*
update after this one. If you want "What's New" to be current
immediately rather than after your next update, copy it manually once:
`sudo cp ~/jen/CHANGELOG.md /opt/jen/CHANGELOG.md` (adjust paths to
your actual git working copy and install directory).

## [5.2.4] - 2026-09-08

### Fix CI failure in 5.2.2's own test suite (5.2.2 never actually shipped)

`tests/test_reservations.py::TestBulkReservationActions::test_bulk_delete_removes_selected_reservations`
failed in CI — a bug in that new test itself, not in
`bulk_delete_reservations()`, which was behaving correctly.

**Cause:** the actual `hosts` row for a reservation is removed by Kea
when it processes `reservation-del` — Kea owns that table, the exact
same way the pre-existing single-item `delete_reservation()` route
already works, and neither route ever issues its own `DELETE FROM
hosts`. The failing test mocked Kea's API (`result: 0` on any command)
and then asserted the `hosts` row was gone from the test database —
but a mocked Kea never touches the real table, so that assertion could
never pass regardless of whether the route's own logic was correct.
The existing `test_delete_reservation()` test already knew this and
only checks `status_code == 200` for exactly this reason; the new
bulk-delete test just didn't follow that established pattern.

**Fix:** rewrote the test to verify what's actually under Jen's
control and observable without a real Kea server — that
`bulk_delete_reservations()` sends the correct `reservation-del`
command (right subnet-id, right MAC, right identifier type) for the
selected host, and reports success. Confirmed the two remaining bulk-
action tests from 5.2.2 (Leases, Devices) don't share this flaw —
those routes mutate `lease4`/`devices` directly via Jen's own SQL with
no Kea API dependency, so asserting the row's state directly against
the test database is valid there.

This test would have failed 5.2.2's own CI too, and did — the release
was never actually confirmed green before being tagged. No application
behavior changes here; this is a test-only fix.

## [5.2.3] - 2026-09-08

### Fix "What's New" showing old releases as the newest

Reported: the About page's changelog viewer (added 5.2.1) showed an
old 3.x-series release at the top, ahead of the actual current
version.

**Cause:** `parse_changelog()` trusted the physical order release
headers appear in CHANGELOG.md, on the assumption the file is always
maintained strictly newest-entry-first. That assumption held for
every test fixture used to verify this module — all newest-first by
construction — which is exactly why it wasn't caught before shipping.
It doesn't hold against the real CHANGELOG.md, which has genuine
multi-year history well before this feature existed (the file's own
intro line references a separate "3.x line" with its own
release-history docs this module never had visibility into) —
something in that older history isn't strictly ordered the way every
entry written during this project has been.

**Fix:** rather than track down the exact historical formatting quirk
responsible, in a file this module can't fully see, entries are now
explicitly sorted by parsed semantic version (descending) after
parsing, instead of trusting file order at all. Numeric comparison,
not lexical — `5.2.10` correctly sorts after `5.2.9`, which plain
string comparison would get backwards. A version string that doesn't
parse cleanly falls back to sorting as the lowest priority rather than
crashing the whole page.

Added `TestVersionSortKey` and three new tests in `TestParseChangelog`
that deliberately build changelog fixtures *out of order* — proving
the fix holds regardless of file order, rather than only checking
against already-sorted input like every existing test here did.

The reports/analytics expansion originally planned for this release
(device churn, busiest-hours, manufacturer breakdown) is real, larger
scope than fit alongside this fix — moved to its own release rather
than shipped half-finished.

## [5.2.2] - 2026-09-08

### Bulk actions for Leases and Devices — and a real bug found along the way

Third release of the 5.2.x series. Set out to extend Reservations'
existing bulk-action pattern to Leases and Devices — turned out
Reservations' bulk actions didn't actually work either.

**Found: Reservations' bulk delete/export were completely unreachable
from the UI.** The JS (`toggleAll`/`updateCount`/`confirmBulk`) already
existed in `reservations.html`, and both backend routes
(`bulk_delete_reservations`, `bulk_export_reservations`) were fully
built and correct — but there was no checkbox, no select-all control,
no action bar, and no `<form>` anywhere in the template to actually
connect them. The exact same "half-wired feature" pattern as the
subnet-notes bug found earlier in this project. The original JS was
also written assuming a single dispatcher endpoint with an `action`
field, which never matched how the two real backend routes actually
work — so even with the markup in place, the wiring itself needed
correcting, not just completing.

- **Reservations** — added the missing markup (checkboxes, select-all,
  action bar, form) and fixed the JS to target each action's real
  endpoint directly. Checkboxes and "Export Selected" are visible to
  any logged-in user (matching `bulk_export_reservations`'s existing
  `@login_required`-only gate); "Delete Selected" is admin/superadmin
  only.
- **Leases** — new `/leases/bulk-release` route and matching UI,
  scoped to active (non-expired), non-reserved leases only — matching
  exactly where the single-lease "Release lease" action already lives.
  Releasing a reserved lease's active binding doesn't accomplish much
  since Kea just reissues the same reservation on renewal; the route
  re-checks this server-side even though the template only ever offers
  a checkbox for non-reserved rows.
- **Devices** — new `/devices/bulk-delete` route and matching UI. Pure
  Jen-side inventory cleanup — no Kea API or lease-table interaction at
  all, so there's no external system to fail against beyond the same
  subnet-access guard the single-device delete route already applies.

All three bulk routes: per-item subnet-access check (a bulk action
can't reach a subnet a restricted admin couldn't touch one at a time),
a single summary flash rather than one per item, and an audit log
entry. Fixed the empty-state `colspan` on Leases and Devices to be
dynamically correct now that column count varies by role and view
state, rather than the previous hardcoded (and already slightly
imprecise) values.

Added real test coverage for all three bulk routes plus the previously
untested Reservations bulk actions — including confirming the
subnet-restriction guard actually holds, that a reserved lease can't
be released via a hand-crafted bulk request even though the UI never
offers it a checkbox, and that the correct markup is now genuinely
present in each rendered page rather than just asserting the JS
functions exist.

## [5.2.1] - 2026-09-07

### In-app changelog viewer + PWA installability

Second release of the 5.2.x series — two small, independent additions
bundled together since neither touches existing data or behavior.

**In-app "What's New" viewer** — Jen has always maintained a genuinely
good CHANGELOG.md, but nothing surfaced it in the app itself. Added:

- **`jen/services/changelog.py`** — a small, purpose-built parser for
  CHANGELOG.md's own consistent format (release headers, subheadings,
  prose, bullet lists with `**bold**`, `*italic*`, `` `code` ``, and
  `[links](url)`). Deliberately not a general markdown library — this
  parses our own file with a format we fully control, not arbitrary
  third-party markdown, so a full parser would be a new dependency and
  a larger, harder-to-audit HTML-output surface for a task this
  constrained. All text is HTML-escaped before any formatting markup
  is reintroduced, verified against actual injection attempts (a
  `<script>` tag and a quote-breakout in a link URL), not just assumed
  safe because the source file is our own.
- Reads the real CHANGELOG.md shipped with the running instance at
  request time, not a bundled/hardcoded copy — the same "don't let two
  sources of truth drift apart" principle behind config drift
  detection (5.2.0) itself.
- Surfaced on the About page: newest release shown expanded, earlier
  ones collapsed behind a "Show details" toggle.

**PWA installability** — Jen was already thoroughly mobile-responsive
but had no web manifest, so it couldn't be installed to a phone home
screen as a standalone app.

- New on-brand icon set (192×192, 512×512, iOS touch icon), generated
  to match the existing teal/blue "Jen" wordmark gradient.
- `static/manifest.webmanifest` plus the corresponding manifest link
  and Apple-specific meta tags in `base.html`.
- **Deliberately no service worker.** This app shows live Kea/lease
  status; a service worker's caching could serve a stale "Kea: Online"
  page while Kea is actually down, which is actively misleading for a
  monitoring tool, not just a UX nitpick. Manual "Add to Home Screen"
  works fully without one; only the fully-automatic install banner
  some browsers proactively show may not appear.

Added `tests/test_changelog.py` (parser correctness and injection
resistance, plus route-level coverage for `/about`, which had none
before this) and `tests/test_pwa_manifest.py` (manifest validity, every
referenced icon file actually existing on disk, and an explicit guard
that fails if a service worker registration is ever added later).

## [5.2.0] - 2026-09-07

### Config drift detection

New feature (first of the 5.2.x series). Jen's own subnet id → name/
CIDR mapping (`extensions.SUBNET_MAP`/`SUBNET6_MAP`, sourced from
Jen's `[subnets]` config file) is not derived from Kea's live config
at all — it's a separate, manually-maintained list kept in sync only
by whoever remembers to update it. This is exactly what caused a real
bug found in practice: selecting "IoT" in a subnet filter silently
returned Production's data, because Jen's stored id for "IoT" no
longer matched what Kea's live config actually assigned that id to.
There was no way to know this had happened until it produced a
confusing symptom.

- **`jen/services/config_drift.py`** — compares Jen's stored subnet
  map against a live `config-get` for both IPv4 and IPv6 (when
  configured), surfacing three distinct problems: a subnet Jen has
  that Kea's live config no longer does, a subnet Kea has that Jen
  never named, and — the critical case, the exact failure mode behind
  the real bug — both sides agreeing a subnet id exists but
  disagreeing on which network it actually is. The core comparison is
  a pure function with no I/O, so it's fully and directly testable
  against hand-built maps; a live-fetch failure is treated as
  "couldn't check right now," never as "Kea has zero subnets" (which
  would otherwise flood false positives during any transient Kea
  outage).

- **Automatic, continuous checking** — wired into the existing
  `check_alerts()` background loop, using the same detected-once/
  resolved-once alerting pattern already used for `kea_down`/`kea_up`
  and `utilization_high`/`utilization_ok` (two new alert types,
  `config_drift_detected` and `config_drift_resolved`), so it doesn't
  spam every 30-second cycle while an issue persists, and lets you
  know when it's fixed too. Respects per-channel subnet scoping like
  every other subnet-specific alert.

- **Manual on-demand check** — Settings → Infrastructure → "Config
  Drift Check" card, matching the existing "Kea Package Status" card's
  pattern, for checking right now without waiting for or digging
  through alert history.

Added `tests/test_config_drift.py`, weighted heavily toward the pure
comparison logic since that's where the feature's actual value lives —
covers the no-drift case, all three issue types individually and in
combination, and the "Kea unreachable must skip rather than report
false drift" case explicitly.

## [5.1.21] - 2026-09-06

### Fix false "kea-dhcp4/kea-dhcp6 not installed" report on a genuinely-running server

Settings → Infrastructure → "Check Installation" (Kea Package Status)
could report both binaries as not installed on a server that was
demonstrably running Kea fine — Control Agent connected, actively
serving DHCP.

**Cause:** the check ran `which kea-dhcp4 kea-dhcp6` over SSH, which
only searches `$PATH`. Paramiko's `exec_command()` runs a
non-interactive, non-login shell by default, and depending on the
target's sshd/PAM configuration, that session's `$PATH` can easily
exclude `/usr/sbin` — exactly where the official
`kea-dhcp4-server`/`kea-dhcp6-server` `.deb` packages install these
binaries (standard Debian policy for system-administration daemons).
A genuinely-installed, genuinely-running server got reported as "not
installed" purely because the check was searching a `$PATH` that never
included the directory the binary actually lives in.

The existing tests for this function never caught it because they only
exercised output *parsing* against a canned stdout string (literally
hardcoding `/usr/sbin/kea-dhcp4` as the fixture text) — never the real
command's actual `$PATH`-dependent behavior against a live, restricted
SSH session. Verified the fix directly: ran both the old and new
commands under a deliberately restricted `$PATH` missing `/usr/sbin`,
confirming the old command fails to find a binary that's genuinely
there while the new one correctly finds it.

**Fix:** now checks `command -v` (kept as the first, cheapest check —
still catches non-standard install locations) OR'd with explicit
`test -x` checks against the standard install directories
(`/usr/sbin`, the real-world location; `/usr/local/sbin`, for a
build-from-source install), so a restricted non-login `$PATH` can no
longer produce a false negative for a binary that demonstrably exists.

Updated the existing tests' canned output to match the new detection
markers, and added a new test that checks the actual SSH command sent
includes the `/usr/sbin/` fallback — confirming the fix mechanism is
present, not just that output parsing still works (which is exactly
what the previous tests already covered without ever catching this).

## [5.1.20] - 2026-09-06

### The action-menu clipping fix, actually fixed this time

v5.1.18's fix for `.action-menu-dropdown` getting trapped in a scroll
box on short/filtered tables did nothing. Confirmed still fully
reproducible on v5.1.19 exactly as originally reported.

**What went wrong:** the CSS overflow "computed-value fixup" rule (one
axis explicitly non-`visible` forces the other axis to behave as
non-`visible` too) operates on the *computed* value, not on whether it
was authored explicitly or left as the default. `overflow-x: auto;
overflow-y: visible;` computes identically to `overflow-x: auto;`
alone — there is no way to fix this by setting overflow properties on
the same element. v5.1.18 shipped a no-op, and its regression test
only checked that the literal string `overflow-y: visible` appeared in
the CSS text, never actual browser clipping behavior, so it passed a
fix that changed nothing.

**The actual fix:** `.action-menu-dropdown` is now repositioned via JS
to `position: fixed` (viewport-relative — genuinely escapes ancestor
overflow clipping, confirmed no ancestor here sets transform/filter/
perspective/will-change:transform, any of which would defeat this)
computed from the trigger button's own `getBoundingClientRect()`, only
while open. Includes a flip-upward fallback when there isn't enough
room below the button (exactly the short-table case reported), closes
on scroll rather than trying to track a moving trigger, and
repositions (without closing) on window resize.

Reverted the ineffective `overflow-y: visible` from `.table-wrap`.

**Verified properly this time**, not just asserted:
- Extracted and syntax-checked the actual shipped JS with Node
- Ran the real positioning math against four scenarios (normal case,
  flip-upward, edge-clamping, and the exact short-viewport/short-table
  case from the report) — all correct
- Ran the actual functions (not a reimplementation) against a real
  jsdom-simulated DOM: confirmed the dropdown genuinely switches to
  `position: fixed` with correct coordinates on open, and all inline
  overrides clear correctly on close

Rewrote `tests/test_table_wrap_overflow.py` (the previous version
tested for the ineffective CSS property) to check for the actual fix
mechanism, and to explicitly guard against the ineffective
`overflow-y: visible` ever being reintroduced and mistaken for
sufficient again. This project has no browser-automation test
infrastructure, so these are structural checks (the right function
exists, calls the right APIs, is wired to the right events) — a real
limitation, not a substitute for confirming this by hand after
deploying it.

Also: swept every comment touched in this release for accidental
word-collisions with existing tests' `assert <word> not in resp.data`
checks (the exact class of self-inflicted CI failure fixed in 5.1.19)
before shipping, rather than after.

## [5.1.19] - 2026-09-06

### Fix CI test failure from v5.1.18's own explanatory CSS comment

`test_kea6.py::TestReservationsV6View::test_v6_view_search_filters_by_hostname`
started failing in CI after v5.1.18 shipped — not a regression in any
actual functionality. That test inserts two IPv6 reservations, one
hostnamed "findme" and one hostnamed "other", searches for "findme",
and asserts the string "other" doesn't appear anywhere in the full
page response — a reasonable way to confirm the non-matching
reservation was correctly excluded from the results.

v5.1.18's fix for the `.table-wrap` overflow bug added a detailed
explanatory comment directly in `base.html`'s `<style>` block,
including the sentence "...one axis is explicitly non-visible and
**the other** is left as the visible default...". Since `base.html` is
the shared page shell rendered on every full-page response, that
comment text — containing the substring "other" — showed up in this
test's response body too, tripping the assertion. The actual
reservation filtering was, and remains, completely correct; only one
reservation was ever rendered in the results table. This was a
collision between an explanatory comment's prose and a test's
substring check, not a functional bug.

Fixed by rewording the comment (no technical meaning changed) to avoid
the literal substring. Swept every other `assert <word> not in
resp.data`-style test in the suite against `base.html` specifically,
since it's the only template rendered on every full page — found four
other superficial matches (`page-header`, `btn-act-edit`,
`btn-act-pin`, `btn-act-del`), all of which are pre-existing CSS class
*definitions* that were already in `base.html` before this session and
only matter in practice for full-page responses; the tests checking
for their absence specifically target HTMX partial responses, which
never include `base.html`'s `<style>` block at all — confirmed no
actual collision there.

No functional changes — comment wording only.

## [5.1.18] - 2026-09-03

### Fix action-menu dropdown getting trapped in a scroll box on filtered/short tables

App-wide UI bug: `.table-wrap` (the container wrapping every list-page
table — Leases, Reservations, Devices, both v4 and v6 variants, Users,
API Keys, Audit Log, Plugins, Search Results, Saved Searches, Alert
Settings, MFA Trusted Devices, the Dashboard's recent-leases widget —
16 templates in total) only ever set `overflow-x: auto`, leaving
`overflow-y` implicit. Per the CSS spec's overflow computed-value
fixup rule, when one axis is explicitly non-`visible` and the other is
left as the default `visible`, browsers force **both** axes to behave
as `auto` — so this container was silently clipping vertical overflow
too, not just the horizontal overflow it was actually meant for.

The visible symptom: `.action-menu-dropdown` (the "⋯" menu) is an
absolutely-positioned child that needs to overflow below the table
when a row near the bottom opens it. With a short, heavily-filtered
result set — one or two rows — there's no natural extra table height
to absorb that overflow, so the dropdown got trapped inside a forced,
tiny scroll region instead of floating naturally above the page,
exactly matching the report: filter down to a couple of devices, open
the "⋯" menu, and end up scrolling inside a cramped box just to click
an item.

Fixed with a single shared CSS rule change (`overflow-y: visible` set
explicitly rather than left implicit) in `base.html` — since every
affected page shares this one container class, this one-line fix
resolves it everywhere at once rather than needing 16 separate
per-template patches. Confirmed no `.table-wrap` usage anywhere
intentionally relied on vertical scrolling (no paired `max-height`
found), and confirmed the dropdown itself has no nested overflow
clipping of its own that would undo the fix one level down.

Added `tests/test_table_wrap_overflow.py`, which parses the actual CSS
rule text (not just a substring match) so a future edit that drops the
explicit `overflow-y: visible` — reintroducing the fixup-rule bug —
fails CI immediately instead of shipping invisibly again.

## [5.1.17] - 2026-09-02

### Decouple Kea health checking from the 30-second monitoring cycle

Investigated a report of a Kea server reboot that Jen never showed as
down. Traced the up/down detection logic exhaustively — the state
machine itself is correct (verified: it alerts immediately if Kea is
already down at Jen's very first check, doesn't false-alarm on a
healthy start, and fires clean down→up/up→down transitions with no
edge case found). The real problem is architectural, not a logic bug:

Every check in `check_alerts()` — Kea health, HA state, lease
tracking, utilization, stale reservations, snapshots, the daily
summary — shared one single 30-second heartbeat. A reboot that's
actually down for less than ~30 seconds (entirely plausible for a
fast VM or a lightweight OS) can fall completely between two polls
and never register as down at all, purely by timing luck. Polling
can't guarantee catching every outage shorter than its own interval,
but coupling a cheap, fast-changing check (is the API up right now?)
to the same cadence as much heavier, far-less time-sensitive work was
making that blind spot needlessly wide.

Kea/HA health is now checked every ~5 seconds (6 times within the
same overall ~30-second cycle the heavier work still runs on) —
shrinking the blind spot from ~30 seconds to ~5 without changing how
often utilization scans, snapshots, or the daily summary run. Also
simplified `last_kea_status` from an awkward bool-or-dict dual-typed
variable to a plain dict throughout, removing a redundant duplicate
`kea_is_up()` call that only fired on Jen's very first-ever health
check.

No behavior change to alert content, thresholds, or any other alert
type — purely a timing fix for how quickly a real outage gets caught.

## [5.1.16] - 2026-09-02

### Per-channel subnet scoping, reserved-lease recurrence control, Telegram rate-limit hardening

Three additions, all in the notification system, following a request
to review the whole alerting pipeline end to end:

- **Per-channel subnet scoping** — each alert channel can now be
  limited to specific subnets for subnet-specific alerts (new lease,
  new device, reserved device online, utilization, pool exhaustion,
  stale reservation). Kea up/down, HA failover, and the daily summary
  are never subnet-scoped, since they aren't tied to one specific
  subnet. New `alert_channels.subnet_scope` column (migration 14),
  same NULL-means-unrestricted convention as `users.subnet_access` and
  `api_keys.subnet_access` — every existing channel keeps alerting on
  everything by default. Unlike those two, a malformed scope value
  fails *open* here (sends anyway), not closed — this is a
  notification preference, not an access boundary, and going silent
  on every alert because of a JSON typo is worse than occasionally
  over-notifying.

- **Reserved-lease notification recurrence is now an explicit choice**
  — a new "Reserved Device Notifications" setting (global, Settings →
  Alerts) lets you pick "every time it comes online" (the v5.1.13
  behavior, and the default) or "only the first time ever" (the
  original, narrower behavior from before 5.1.13, now offered
  as a documented option instead of something that could only happen
  by accident).

- **Telegram rate-limit handling** — Telegram's Bot API returns HTTP
  429 with a `retry_after` value when you exceed roughly one message
  per second to the same chat, with no handling for that previously. A
  burst of several devices reconnecting within the same 30-second poll
  cycle (e.g. after an outage) sends that many `sendMessage` calls
  back-to-back with no delay between them — enough to trip this limit
  and permanently drop whichever messages got rate-limited, no retry,
  nothing to show for it beyond a generic `failed` row in `alert_log`.
  One retry, honoring Telegram's own requested wait (capped at 10s so
  a single alert can't stall the whole poll cycle), covers the
  ordinary burst case.

Also re-confirmed by tracing the code directly: `new_reserved_lease`
was NOT still firing only once — that was fixed in 5.1.13 and remains
correct. If reserved-device alerts still aren't showing up after this
release, the next thing to check is which version is actually running
live, given how much churn this alert type has had across 5.1.11–13.

## [5.1.15] - 2026-08-31

### Fix silent per-message alert failures caused by unescaped device hostnames

Root cause of "some notifications never go out" (as distinct from "no
notifications go out," already fixed in 5.1.14, and "this specific
alert type never fires," already fixed in 5.1.11–5.1.13): a device's
DHCP hostname (option 12) is fully attacker/device-controlled — any
client on the network can set it to anything, including raw `&`, `<`,
`>`. Telegram (`parse_mode=HTML`) and Pushover (`html=1`) both strictly
validate the outgoing message as HTML and reject the **entire send**
if it doesn't parse. An ordinary, not-even-malicious hostname like
`AT&T-Hotspot` was enough to silently kill every `new_lease`/
`new_device`/`new_reserved_lease` alert for that one device, every
single time its lease went active, while every other device on the
network kept alerting fine. No retry, nothing surfaced anywhere except
a `failed` row in `alert_log` that nobody's watching in real time —
exactly the "some, not all, and seemingly random" pattern reported.

Fixed by HTML-escaping the untrusted value (`hostname`) at each call
site in `check_alerts()`, via a new `safe_text()` helper — deliberately
**not** applied generically to every kwarg inside `render_template_str`,
since `daily_summary`'s `summary` kwarg is pre-built HTML from Jen
itself (deliberate `<b>` tags); blanket-escaping every kwarg would have
turned that into visible `&lt;b&gt;` text instead of fixing anything.
Slack/webhook/ntfy/Discord — which strip HTML tags via regex rather
than validating them — now also unescape the stripped text afterward,
so a hostname's escaped entities render as the actual characters for
recipients that don't parse HTML at all, rather than showing literal
`&amp;` in the message.

Added `tests/test_alerts.py::TestUntrustedHostnameHtmlEscaping`,
including a regression test asserting `daily_summary`'s own markup
survives the fix untouched.

## [5.1.14] - 2026-08-31

### The real root cause of "subnet filters don't apply": htmx was never actually vendored

`static/js/htmx.min.js` — the JS library every `hx-get`/`hx-trigger`/
`hx-target`/`hx-push-url` attribute in the entire app depends on — was
a 42-byte placeholder comment (`// HTMX 1.9.12 - replace with actual
file`), not the real library. Confirmed present as far back as v5.1.9,
the earliest version audited, so this predates every fix in this
series and has nothing to do with any of them.

This is the actual explanation for every "I select a subnet and it
doesn't filter" report investigated across 5.1.9–5.1.13: no JS ever
ran to intercept the selection and fire the AJAX request. The
`<select>` element visually kept showing whatever the user picked —
that's native browser behavior, unrelated to JS — while the request
that was supposed to apply the filter simply never happened. On pages
with a real `<button type="submit">` on a plain `method="GET"` form,
the browser's own non-JS fallback could still produce a real
navigation; on the live-filter (`change`-triggered) path relied on
elsewhere, nothing fired at all. The three v5.1.12 subnet-filter
consistency fixes (existence/access validation across Leases, Devices,
Reservations) were real and correct fixes for what they addressed, but
they could never have been the actual cause of what was being
reported, because the request carrying the filter value often never
reached the server in the first place.

Fixed by replacing the placeholder with the genuine htmx 1.9.12
minified build (verified against npm's published shasum before use).

**Added `tests/test_htmx_vendoring.py`** to close the gap that let
this ship silently for so long: checks the vendored file is
appropriately sized and contains real htmx content, not just a
same-named stub. This mirrors a check that already exists for
Chart.js (`test_reports.py`) — that fix's own docstring named
htmx.min.js as following the same vendoring convention, but the
equivalent verification for htmx itself was never actually written
until now. No test in this suite loads a real browser or JS engine —
the existing htmx-behavior tests only exercise the server's response
to a simulated `HX-Request` header — so nothing here previously could
have caught a client-side asset being silently wrong.

## [5.1.13] - 2026-08-31

### Fix new_reserved_lease firing logic (was shipped incorrect under the 5.1.12 label)

`new_reserved_lease` (added below in 5.1.12) shipped with the wrong
firing semantics: it fired only once per MAC, ever — the same
"genuinely never seen before" logic `new_device` uses. For a device
that's already been reserved and seen for a while (the normal case),
that means it would never fire again, no matter how many times that
device's lease actually goes active — moving subnets, coming back
online after being off. That's exactly backwards from what the alert
type exists for.

Fixed by making reservation status a tag on the *same* freshness check
`new_lease` already uses (was this IP active as of the last 30-second
poll), instead of a reason to run a separate one-time check. A reserved
lease going newly active now fires `new_reserved_lease` every time,
not just the first time in Jen's history; a mere renewal of an
already-active reserved lease still stays silent, exactly as before.

This also simplified the implementation — one query instead of two, no
separate reservation lookup needed per cycle.

**Note on versioning:** the incorrect version of this logic was
mistakenly repackaged and re-presented under the "5.1.12" label after
an initial correction attempt, meaning two different code payloads
briefly existed under the same version string. If you deployed
anything calling itself 5.1.12, please redeploy this release
regardless of when you pulled it, to be certain you're running the
corrected logic. Version numbers should never be reused once a build
has been shared — this was a process mistake worth naming plainly.

## [5.1.12] - 2026-08-27

### New alert type, and consistency fixes for subnet filtering across Leases/Devices/Reservations

- **New `new_reserved_lease` alert type** (`jen/services/alerts.py`) —
  `new_lease`/`new_device` are built from a query that deliberately
  excluded any lease matching a reservation entirely, to avoid
  re-alerting on every renewal of every statically-reserved device.
  That also meant a reserved device's lease going newly active — moving
  subnets, coming back online after being off — was invisible, not just
  on its first-ever appearance but every single time. Reservation status
  is now a tag on the exact same freshness check `new_lease` already
  uses (an IP not seen active last cycle), rather than a reason to skip
  that check altogether — so a reserved device's lease going active
  fires `new_reserved_lease` every time it happens, while a mere
  renewal of an already-active reserved lease still stays silent, same
  as it always has for the dynamic pool. Selectable per-channel and has
  its own editable template, same as every other alert type.

- **Subnet-filter consistency across Leases/Devices/Reservations**
  (`jen/routes/leases.py`, `devices.py`, `reservations.py`) — auditing
  all three pages side by side surfaced two one-directional gaps:
  - The v4 Leases filter already verified a submitted subnet id actually
    exists in `SUBNET_MAP` before using it, falling back to "all"
    otherwise. Devices and Reservations were missing that same guard —
    a stale or mistyped subnet id (e.g. left over after a Kea-side
    subnet renumbering) would filter directly on whatever the id
    happened to currently mean, with no indication the requested
    subnet didn't match what was returned. All three v4 views now
    apply the same existence check consistently.
  - Conversely, all three IPv6 views checked `SUBNET6_MAP` membership
    but never the user's own subnet access — a subnet-restricted user
    could view any v6 subnet's leases/devices/reservations by id
    regardless of their own restrictions. Now enforced consistently
    with the same paired-v4-subnet access rule global search already
    uses (an unpaired v6 subnet has no v4 side to inherit access from,
    so it's restricted to unrestricted/superadmin users).

Neither of these subnet-filter fixes changes behavior for an
unrestricted (superadmin, or admin with no subnet_access set) user
selecting a subnet id that legitimately exists — only for ids that
don't exist at all, or that a restricted user shouldn't be able to see.
If a page's dropdown shows a subnet by name and filtering by it still
returns another subnet's data, that id exists in Jen's own `[subnets]`
config but no longer matches what Kea's live config actually assigns
that id to — worth checking directly, since neither of these fixes
can correct a genuine mismatch between Jen's config and Kea's own.

## [5.1.11] - 2026-08-23

### Security/reliability: session-cache staleness, per-key API scoping, alert-template resilience

Three fixes from a continued audit pass, following up on v5.1.9/v5.1.10:

- **Stale session cache on revoked access** (`jen/__init__.py`, `users.py`) —
  `load_user()`'s session-cache fast path trusted `session['_user_cache']`
  (role, subnet access, session timeout) indefinitely once set at login,
  with no way for the server to invalidate one specific already-open
  session. An admin demoting a user, restricting their subnets,
  shortening their timeout, or deleting their account outright had no
  effect on that user's current session until it happened to expire on
  its own — using the OLD, possibly-longer cached timeout. Added
  `users.token_version` (migration 12), bumped on every such change.
  `load_user()` now does one cheap indexed `SELECT token_version` before
  trusting the cache: match → serve from cache as before (same
  performance profile for the unchanged case); mismatch → full refetch
  and cache refresh; no row at all (deleted account) → cache dropped and
  the user is logged out immediately. Also removed two `_g._route_start`
  lines in `load_user()` — confirmed dead, set but never read anywhere.

- **API keys had no scope of their own** (`jen/routes/api.py`,
  `templates/api_keys.html`) — every `/api/v1/*` endpoint returned data
  for ALL subnets for any valid key, regardless of who created it or
  what subnets *they* could see. Since subnet-restricted admins (not just
  viewers) can create API keys, a restricted admin could mint a key with
  more access than their own account has. Added `api_keys.subnet_access`
  (migration 13, NULL = unrestricted, same convention as
  `users.subnet_access`) — a key's scope is now chosen explicitly at
  creation time, independent of the creating user, and is clamped
  server-side to never exceed what the creating user can themselves see
  (checked against a hand-crafted request too, not just the form). All
  six `/api/v1/*` read endpoints now filter/deny by the key's own scope;
  a lease/device outside scope 404s the same way a nonexistent one would.

- **`render_template_str` (alerts.py)** — previously only caught
  `KeyError` from a malformed admin-authored alert template. Any other
  `str.format()` failure (`IndexError`, `ValueError`, `AttributeError`)
  propagated out of `send_alert()`; because `check_alerts()`'s
  `kea_down`/`kea_up`/`new_lease`/`new_device`/`ha_failover` calls aren't
  individually wrapped, that exception skipped every remaining check for
  the rest of that 30-second cycle — utilization, stale-reservation,
  snapshot, daily summary — and repeated on every subsequent cycle for as
  long as the bad template existed, with only a log line to show for it.
  Now falls back to the raw template on any formatting failure.

No functional changes to any endpoint's read-only nature; API responses
for existing unrestricted keys are unaffected (NULL scope = all subnets,
same as before this release).

## [5.1.10] - 2026-08-23

### Security: fixed stored XSS in the dashboard device widget, wired up subnet notes

Found during a follow-up audit of the frontend/HTMX layer requested after
v5.1.9:

- **Stored XSS in "Top Active Devices"** (`dashboard.html`) — the
  `loadTopDevices()` widget built its table with string-concatenated
  `innerHTML`, including the device's DHCP-reported hostname with no
  escaping. A DHCP client's hostname option is attacker-controlled — any
  device on the network can set it to arbitrary text — so a malicious
  hostname rendered as live HTML/JS in the browser of any logged-in user
  who viewed the dashboard, including superadmins. Added a shared
  `escapeHtml()` helper in `base.html` and applied it to every
  device-supplied field in that widget (name, hostname, IP, subnet,
  manufacturer). Every other place hostname is displayed already goes
  through server-side Jinja autoescaping (or the `hostname` filter) and
  was unaffected.
- **Subnet notes feature completed** (`subnets.html`) — the notes
  editor JS (`editNote`/`saveNote`/`cancelNote`) and its backend route
  (`/subnets/save-note`) already existed and worked, but the template
  never rendered the `note-display-*`/`note-edit-*`/`note-text-*`
  elements the JS depended on, so the feature was unreachable. Added the
  missing markup to each subnet card (admin/superadmin only, matching
  the existing edit/delete controls), and escaped saved notes on the
  client side with the same `escapeHtml()` helper as a second line of
  defense — the initial page-load render already went through Jinja
  autoescaping.

No Python changed — templates only. No functional changes to any
existing route or permission model.

## [5.1.9] - 2026-08-18

### Security: hardened self-update extraction and SSH host-key verification

Found via a security-scanning pass (bandit + hand-tracing of every
flagged path, plus a hadolint check on the Dockerfile):

- **Self-update tarball extraction** (`settings.py`) — the member
  filter for the downloaded release tarball only checked the name
  (`startswith("jen/")`, no `..`), not the member *type*. A symlink or
  hardlink member could pass that filter and, once extracted, point
  outside the temp directory. The filter now also requires
  `m.isfile() or m.isdir()` and rejects absolute paths, so only plain
  files and directories are ever extracted.
- **SSH known-hosts loading** (`auth.py`) — `paramiko_load_known_hosts()`
  previously logged a warning and continued if the known-hosts file
  couldn't be loaded (corruption, permissions, disk error). Combined
  with `AutoAddPolicy()`, that meant a load failure silently disabled
  host-key verification — every host would be re-trusted as if seen for
  the first time. It now raises instead, so the failure surfaces as a
  real connection error through the existing SSH try/except in every
  caller, rather than a log line nobody sees.
- **Dockerfile** — added `--no-cache-dir` to the pip install step
  (hadolint DL3042).

No functional or UI changes. 616/617 tests passing — the one failure
(`test_ipam_manifest_applies_correctly`) fails only in a full-suite run
and passes cleanly in isolation, pointing to shared-DB-state/test-order
leakage in `test_plugin_migrations.py` rather than anything touched by
this release (neither changed file goes near plugin migrations). Not
independently confirmed against unmodified v5.1.8 — worth a look, but
not blocking this release.

## [5.1.8] - 2026-08-17

### Fix: static-asset deploy fix was overwriting custom favicons

Both the `install.sh` fix (v5.1.5) and the self-update fix (v5.1.6)
for the Reports/Chart.js deployment gap blanket-copied the whole
`static/` tree from the release tarball onto the live install. That
was correct for vendored assets like `chart.umd.min.js` and
`htmx.min.js`, but wrong for `favicon.ico`: it's shipped in the
tarball as the stock default, but it's *also* the exact path
Settings → System writes a user-uploaded favicon to
(`extensions.FAVICON_PATH`). Every update — manual `install.sh
--upgrade` or the self-update button — was silently overwriting a
real custom favicon with the stock one, a real regression a user hit
directly.

### What changed for users

- A custom favicon uploaded via Settings → System now survives every
  future update. If yours was already overwritten by v5.1.5–v5.1.7,
  you'll need to re-upload it once after this update; from here
  forward it won't happen again.
- Fresh installs, and installs that never had a custom favicon,
  continue to get the shipped default exactly as before.

### What changed under the hood

- `install.sh` and `jen/routes/settings.py::self_update()`: both now
  back up any existing `static/favicon.ico` before the recursive
  `static/` copy runs, then restore that backup afterward — so
  whatever was there before (default or custom) survives untouched,
  and the shipped default is only ever installed when nothing exists
  yet at all. Same semantics `nav_logo` and `static/icons/custom/`
  already get, just applied to a file that (unlike those two) actually
  ships in the tarball too.
- Verified two ways: a direct simulation of the exact command sequence
  against a real temp directory (not just checking the generated
  script's text) for both the "custom favicon survives an update" and
  "fresh install still gets the default" cases, plus text-level checks
  confirming the backup happens before the static/ copy and the
  restore happens after it, so the ordering can't silently regress.
- 4 new tests in `tests/test_self_update.py` for the self-update code
  path specifically; the `install.sh` side was verified by direct
  bash-script simulation (not covered by the Python test suite, since
  `install.sh` does real systemd/apt/sudoers operations that aren't
  meaningfully unit-testable) — same verification approach used for
  the v5.1.5 `install.sh` fix.

## [5.1.7] - 2026-08-17

### Unblocking the v5.1.6 self-update fix (no functional changes)

v5.1.6 fixed self_update()'s static-asset copy logic — but that fix
could never take effect on the update that installed it, because
self_update() always runs using the code already on disk *before* the
update starts, not the new code inside the tarball being installed.
Anyone updating from v5.1.5 to v5.1.6 via the button ran v5.1.5's old,
still-broken copy logic to do it, so chart.umd.min.js still never got
installed even though v5.1.6's tarball genuinely contained it — and
the update button won't offer anything once you're already on the
latest tag, so there was no way to retrigger it without a new version
existing to update to.

This release is purely a version bump for that reason. No code
changed. Once this is live as the latest release, clicking Update
runs v5.1.6's already-correct copy logic (now running on the box
doing the updating) against this tarball, which finally installs
`static/js/chart.umd.min.js` correctly.

### What changed for users

- Reports charts should finally render after this update, if you
  updated to v5.1.6 via the self-update button rather than a manual
  `install.sh --upgrade` (which wasn't affected by this particular
  bootstrap gap, since it always re-derives its file list from
  whatever's in the currently-extracted tarball rather than from
  already-running code).

## [5.1.6] - 2026-08-17

### The self-update button had its own, separate static-assets gap

v5.1.5 fixed `install.sh` so a manual `install.sh --upgrade` correctly
deploys vendored static assets like `chart.umd.min.js`. That fix never
touched the in-app self-update button (Settings → Infrastructure →
Update), because it's a completely independent code path — its own
hand-maintained list of what to copy, generated into a helper script
and run via sudo, living entirely in `jen/routes/settings.py`. That
list had a comment explicitly excluding "other static/ subfolders
(nav_logo, favicon, generated JS, etc.)" — treating vendored release
assets the same as genuine user uploads. The Reports page stayed
broken for anyone using the self-update button specifically, on every
release, regardless of what v5.1.5 fixed elsewhere.

### What changed for users

- Reports charts actually render after clicking Update in Settings →
  Infrastructure, not just after a manual `install.sh --upgrade`.
- `favicon.ico` and `htmx.min.js` also get updated on self-update now,
  for the same reason.

### What changed under the hood

- `jen/routes/settings.py::self_update()`: replaced the
  `static/icons/brands/*.svg`-only copy command with a recursive copy
  of the whole extracted `static/` directory into the install dir,
  mirroring the v5.1.5 `install.sh` fix. `static/icons/custom/` (user
  uploads) is gitignored and never present in the release tarball, so
  this copy cannot reach it — confirmed by a real test asserting
  `icons/custom` never appears anywhere in the generated helper
  script.
- 3 new tests using the existing real-tarball-and-captured-helper-
  script pattern from the v4.4.16 `run.py` regression test: the
  recursive static copy command is present, it never references
  `icons/custom` or `rm -rf`s anything under `static/`, and
  self-update still succeeds against a tarball with no `static/`
  directory at all (older/malformed release, shouldn't crash).

## [5.1.5] - 2026-08-17

### install.sh wasn't actually deploying the Reports fix

v5.1.4 vendored Chart.js locally to fix the Reports page, but the fix
didn't actually take effect on deployment: `install.sh` copies files
into the live install directory using a hand-maintained per-file list
(it only knew about `htmx.min.js` and `icons/brands/*.svg` by exact
name), and `chart.umd.min.js` was never added to that list. The
browser requested `/static/js/chart.umd.min.js`, got a 404, and the
`<script>` tag failed to load with no visible error — so the symptom
looked identical to the original CDN bug even though that part of the
fix was correct.

### What changed for users

- Reports charts actually render now after upgrading. Confirmed by
  simulating both a fresh install and an upgrade of a pre-5.1.4
  install against a realistic directory layout before shipping this.
- `favicon.ico` gets installed too — it had the exact same gap
  (missing from every install, not just this release, simply less
  noticeable than a broken feature page).
- `install.sh` no longer reaches out to `unpkg.com` over the network
  at install time to fetch htmx as a fallback — everything it needs is
  already bundled in the package tarball, so there's no reason for
  install-time internet access at all.

### What changed under the hood

- `install.sh`: replaced the hand-maintained per-file copy list
  (`icons/brands/*.svg`, `htmx.min.js` with a `curl` fallback to
  `unpkg.com`) with a single generic `cp -r "$SCRIPT_DIR/static/."
  "$INSTALL_DIR/static/"`, so any file added to `static/` in the
  future is installed automatically without needing a matching
  `install.sh` change. `static/icons/custom/` (user-uploaded device
  icons) is gitignored and never present in the source tree, so this
  copy cannot touch it — verified directly by simulating an upgrade
  with a fake pre-existing custom icon in place and confirming it
  survived.

## [5.1.4] - 2026-08-17

### Reservation active/inactive status, Reports fix, unified action menus

Three related changes: the Reservations page now shows whether each
reserved IP is actually in use right now; the Reports page's charts,
which were silently failing to render, are fixed; and every page with
a row of action icons (edit/reserve/delete and similar) now uses one
consistent "⋯" action-menu component instead of the old fixed icon
row, whose width and icon set used to shift depending on which
actions applied to a given row.

### What changed for users

- **Reservations**: a new Status column — **● Active** (the reserved
  IP currently has a live, non-expired lease bound to it), **○
  Inactive** (no current lease at that address), or **⚠️ Conflict**
  (the address is currently leased, but to a different MAC than the
  reservation itself). A new Status filter (All / Active only /
  Inactive only) alongside the existing subnet and search filters.
- **Reports**: charts render again. Root cause was Chart.js loading
  from an external CDN at runtime with no error shown on failure —
  fixed by vendoring it locally, matching the same convention already
  used for htmx.
- **Unified row actions**: Devices, Leases, Reservations, Database
  (backups), Settings → Alerts, and Settings → API Keys all now show a
  single "⋯" button per row that opens a dropdown of the actions that
  apply to that row. Rows that used to lose an icon or shift width
  depending on state — a device that already has a reservation, a
  lease already tied to a reservation, an API key that's already
  revoked — now show an explicit, always-present entry for that state
  (e.g. "Reservation exists", grayed out) instead of silently omitting
  the icon. A handful of other pages (Infrastructure's extra-server
  rows, the nav logo remover, plugin uninstall, saved-search delete,
  custom icon delete) keep a single button rather than a dropdown,
  since they have one incidental action next to a primary labeled
  button and no shifting-row problem to fix — those were simply
  re-skinned with the same icon set for visual consistency.
- Icons switched from emoji to small inline SVGs everywhere — no
  external icon font, no CDN dependency.

### What changed under the hood

- `jen/routes/reservations.py`: the v4 reservation query gained a
  `LEFT JOIN lease4` (matched on address, restricted to `state=0 AND
  expire > NOW()`) to compute active/conflict status per row, plus an
  `EXISTS`/`NOT EXISTS` clause for the status filter.
- `static/js/chart.umd.min.js` (new) — Chart.js 4.4.1, vendored.
  `templates/reports.html` now loads it locally instead of from
  cdnjs.cloudflare.com.
- `templates/_icon_sprite.html` (new) — hand-authored inline SVG macros
  (edit, trash, pin, dots, download, test, pause).
- `templates/base.html` — new `.action-menu` CSS component (same
  checkbox-toggle mechanism already used for the nav avatar dropdown,
  so open/close works without JS; a small script handles outside-click
  close, Escape, single-menu-open, and closing the menu when an item
  inside it is clicked).
- `_device_rows.html`, `_lease_rows.html`, `_reservation_row.html`,
  `database.html`, `settings_alerts.html`, `api_keys.html` rewritten
  to use the new pattern.
- 30 new tests: 8 for reservation status (active/inactive/conflict,
  expired/released leases not counting as active, filter correctness),
  7 for the Reports fix (no CDN reference remains, the vendored file
  loads and is served, real `lease_history` data renders correctly),
  and 15 across the action-menu conversions (Devices, Leases, and the
  Settings pages), specifically covering the conditional-item-count
  cases — a reserved device, a lease with a reservation, a revoked API
  key — that the redesign exists to fix.

## [5.1.2] - 2026-08-17

### Kea package detection and one-click install

A missing `kea-dhcp4`/`kea-dhcp6` binary previously surfaced as a raw
Python traceback in the config-authoring and subnet-edit preview
panels — genuinely broken output, not just unpolished. Fixed, and
turned into a real capability: Jen can now tell you whether the Kea
packages are actually installed and install them for you.

### What changed for users

- Settings → Infrastructure has a new "Kea Package Status" card
  (superadmin only) — "Check Installation" reports whether
  `kea-dhcp4-server`/`kea-dhcp6-server` are present on each configured
  server, with an inline "Install" button for anything missing.
- The "Author a starting config" wizard now catches a missing binary
  during Preview & Validate and offers to install it right there,
  re-running validation automatically afterward.
- The same clean handling was applied to the existing v4/v6 subnet-edit
  preview and apply flows, which had the identical latent bug.

### What changed under the hood

- `jen/services/kea_authoring.py`: `detect_installed_kea_services()`
  (checks both protocols together via `which`) and
  `install_kea_service()` (`apt-get update && apt-get install -y
  kea-{service}-server` over SSH, targeting Jen's documented Ubuntu
  24.04 platform).
- All three script generators that shell out to `kea-dhcp4/6 -t`
  (`kea_authoring.py`, `kea6.py`'s subnet patch script, and
  `subnets.py`'s v4 equivalent) now catch `FileNotFoundError` around
  the `subprocess.run()` call and emit a clean `missingbinary:<name>`
  sentinel instead of letting the traceback reach the browser.
- Two new routes: `POST /settings/infrastructure/check-kea-binaries`
  and `POST /settings/infrastructure/install-kea-binary/<service>`,
  both superadmin-gated.
- 20 new tests, including one that confirms all three generated remote
  scripts remain valid Python after the fix, and one reproducing the
  exact reported bug (missing binary during config authoring) to
  confirm the response is now structured JSON, never a traceback.

## [5.1.1] - 2026-08-17

### Fix: "Author a starting config" required subnets that had no way to be added

The wizard shipped in 5.1.0 required at least one subnet to already
exist in Jen for the target protocol before it would even render the
form — but authoring a config from scratch is exactly the situation
where nothing exists there yet, and there was no UI path to add a v6
subnet ahead of time. The only way through it was hand-editing
`jen.config` directly.

Subnets are now defined inline in the wizard itself (one per line,
`id = name, cidr[, paired_v4_subnet_id]` — the same syntax
`jen.config`'s own `[subnets]`/`[subnets6]` sections already use, and
pre-filled from any subnets Jen already knows about). On a successful
write, those subnets are saved into Jen's own config automatically, so
they show up on the Subnets page from then on without a separate step.

## [5.1.0] - 2026-08-17

### Author a starting kea-dhcp4.conf / kea-dhcp6.conf

Settings → Infrastructure now has an "Author a starting config" flow
for either protocol, for the case where Jen is managing a Kea install
that doesn't have a config file yet — most commonly, adding IPv6 to an
existing IPv4 deployment.

### What changed for users

- New buttons on the Kea API and Kea6 API cards in Settings →
  Infrastructure: "Author a starting kea-dhcp4.conf" / "kea-dhcp6.conf"
  (superadmin only).
- If the other protocol's config already exists on the target server,
  interfaces and database connection settings are pulled from it
  automatically rather than asked for — enabling IPv6 alongside a
  working IPv4 setup reuses what's already there. Live interface
  detection over SSH is the fallback only when neither protocol has a
  config yet.
- The Control Agent's own config is read to find the correct
  control-socket path for the new service, so the generated file is
  actually reachable through the same CA Jen already talks to.
- Subnets to include come directly from Jen's own configured subnet
  list, with a full-CIDR default pool narrowed later via the existing
  Subnets → Edit flow.
- Same Preview & Validate pattern as subnet editing: the generated
  config and each server's `kea-dhcp4/6 -t` result are shown before
  anything is written. Refuses to overwrite an existing file unless
  explicitly told to, and backs up first when it does.
- The IPv6 toggle's old "create it manually first" message now links
  directly to this flow instead.
- Deliberately excluded: HA peer configuration (never generated), and
  hooks beyond `host_cmds`/`lease_cmds` (the two Jen's own commands
  actually depend on) — not a guess at what a broader setup might want.

### What changed under the hood

- **`jen/services/kea_authoring.py`** (new) — shared between both
  protocols: `detect_sibling_config()` (reads the other protocol's real
  config, never surfaces its database password), `autodetect_interfaces()`
  (SSH-based fallback), `detect_ca_socket_path()`, `build_new_kea_config()`,
  and `render_author_config_script()` (same dry-run-then-apply contract
  as every other config-writing path in this project).
- **New routes** in `jen/routes/settings.py`:
  `GET /settings/infrastructure/author-kea/<service>`,
  `POST .../preview`, `POST .../<service>` — superadmin-gated.
- **`templates/author_kea_config.html`** (new).
- 41 new tests, including confirming the dry-run preview path sends
  exactly one SSH command per server (never a write), that a real v4
  config's database password never leaks through sibling detection,
  and that every combination of the generated remote script (dry-run/
  apply × overwrite/no-overwrite) is valid Python.

## [5.0.0] - 2026-08-16

### IPv6 (DHCPv6) support

The largest single change in Jen's history — full IPv6 visibility
across every major page, plus write support for reservations and
subnet editing, built alongside Jen's existing IPv4 management rather
than replacing any of it. Ships as `5.0.0`, not a `4.5.x` patch series,
to signal the scale honestly rather than bury it.

**Off by default, on every install — new and existing.** Nothing about
this release changes behavior for a v4-only setup: `ipv6_enabled`
defaults to `false`, `[kea6]`/`[kea6_db]`/`[subnets6]` are optional
`jen.config` sections that don't need to exist, and every v6 code path
checks the flag before doing anything. This is the single most heavily
tested property of this release — see `docs/ARCHITECTURE.md` §5 for the
full design writeup, including what's deliberately deferred and why.

### What changed for users

- **Settings → Infrastructure**: a new "Kea6 Control Agent API"
  section with the "Enable IPv6 support" toggle (superadmin only).
  Flipping it doesn't just change what Jen displays — it SSHes to every
  configured Kea server, confirms `kea-dhcp6.conf` actually exists, and
  starts/stops `kea-dhcp6-server` for real.
- **Leases, Devices, Reservations pages**: a new `IPv4 | IPv6`
  segmented control, entirely absent (not just disabled) when no IPv6
  subnets are configured. The Devices view groups leases by DUID so a
  single device's address and delegated-prefix leases show as one row,
  and shows a manufacturer icon when the DUID embeds a recoverable MAC
  (DUID-LL/DUID-LLT) — never a guessed one otherwise.
- **Subnets page**: v6 subnets tagged and shown either as a second
  detail block on a paired v4 card (via an optional config-driven
  `paired_subnet4_id`) or as their own card. Admins get a real "Edit"
  flow — address pool, preferred/valid lifetime, T1/T2, DNS — with the
  same dry-run Preview & Validate safety net v4.4.24 established:
  `kea-dhcp6 -t` runs against every configured server before Apply is
  even clickable, and the live config is never touched by the preview.
- **Reservations page**: admins can add or delete a v6 reservation
  (address, delegated prefix, or both on the same DUID) directly
  through Kea's own API — no manual JSON editing.
- **Dashboard**: a genuine IPv6 summary card (active leases,
  reservations) when enabled; an explicit "(IPv4 only)" label on the
  existing totals widget when it isn't — never a silently-incomplete
  number either way.
- **Global search** now covers IPv6 leases and reservations, respecting
  the same paired-subnet access rule as everywhere else: a subnet-
  restricted user sees v6 results only for subnets paired with a v4
  subnet they already have access to.
- **`/metrics`** gains `jen_ipv6_enabled`, `jen_subnet6_active_leases`
  (labeled by IA_NA/IA_PD), `jen_subnet6_reserved_hosts`, and
  `jen_kea6_up` — separate metric names, not folded into the existing
  v4 gauges.
- **IPAM Lite and Network Discovery plugins** now show an in-app note
  (only when IPv6 is enabled) and document in their own READMEs that
  they remain IPv4-only for this release — a full-address-space view
  doesn't have a sane equivalent for a `/64`.

### What changed under the hood

- **`jen/services/kea6.py`** (new) — the entire v6 service layer: Kea
  API command wrappers, the read layer (`list_lease6()`,
  `get_ipv6_reservations()`, `list_lease6_devices()`), the write layer
  (`add_v6_reservation()`/`delete_v6_reservation()`,
  `build_subnet6_patch_script()`), and the SSH-based service-state
  orchestration for the enable/disable toggle. `lease6`/`hosts`/
  `ipv6_reservations` column shapes confirmed directly against Kea's
  real `dhcpdb_create.mysql`, not assumed from the v4 schema — notably
  `lease6.address` is `VARCHAR(39)`, not the `INET_ATON` integer v4
  uses.
- **`jen/models/db.py`** — `kea6_db()`/`get_kea6_db()`, which reuse the
  existing `kea_db` connection pool when `[kea6_db]` targets the same
  database as `[kea_db]` (the common case) rather than always opening a
  redundant second pool.
- **`jen/models/migrations.py`** — migration 11, `lease6_history`.
  Deliberately a separate table from `lease_history`, not columns
  bolted on: NA/PD counts aren't comparable quantities, and a `/64` has
  no finite "percent used" the way a v4 `/24` does. Applies
  automatically on next restart like every other migration in this
  project's history — no manual step.
- **`jen.config`** — new optional `[kea6]`, `[kea6_db]`, `[subnets6]`
  sections. Every `[kea6]`/`[kea6_db]` value falls back to its v4
  counterpart when absent. `[subnets6]` entries accept an optional
  third field, `paired_v4_subnet_id`, for the Subnets page pairing.
- **Test suite**: `tests/test_kea6.py`, ~150 tests covering every layer
  above — config fallback, the DUID/MAC extraction edge cases (DUID-LL,
  DUID-LLT, DUID-EN, DUID-UUID), the one-to-many reservation shape, the
  toggle's all-or-nothing success semantics, and — critically — that
  the subnet-edit preview endpoint never sends more than one SSH
  command (the dry-run test), never a second apply/restart call.
- Found and fixed a real pre-existing test-isolation bug along the way:
  `tests/conftest.py`'s `_patch_extensions()` predated the `KEA6_*`
  extensions fields and never reset them, which silently corrupted
  global state for any test running after one that called
  `AppConfig.apply()`/`reload()` — invisible until this release's DB
  connection-pooling logic started comparing `KEA6_DB_HOST` against
  `KEA_DB_HOST`.

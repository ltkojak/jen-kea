# IPAM Lite Plugin — Changelog

## [1.10.2] - 2026-12-28

Fixes from the pass on Jen 7.4.0-beta.5. There is no migration, `plugin_api` stays 3 and `requires_jen` is 7.4.0.

### A client with two network interfaces is no longer in conflict with itself

A client has one DUID, often made from its first interface, and uses it on every interface, and Kea by default (`mac-sources: any`) records for an IPv6 lease the MAC inside that DUID. So a laptop whose address is reserved by its DUID, with an IPAM entry "planned" by its Wi-Fi MAC, was saved while the address was only reserved and turned into a **Conflict** with an alert on the day the laptop took its lease: the lease's MAC was the Ethernet one from inside the DUID. A MAC that is only the one inside the holder's DUID now counts as no MAC, so it cannot be told whether the two are one client, and on a reserved address that means no conflict, no alert and a save that is allowed. A MAC Kea learned some other way, or another DUID, is still another client. It also means that a different device's MAC in the entry, on an address reserved for a client whose lease carries only the DUID's MAC, is not noticed: write the DUID in the entry to have it checked. A lease on an address that nobody reserves is unchanged: an entry must carry that lease's DUID or MAC.

### A refusal asks only for what an entry can carry

The refusal to mark a reserved or leased address said "An entry that carries the reservation's own DUID or MAC can be." also where the holder has no MAC (a lease whose DUID holds none) or neither (a reservation by flex-id). The advice now names what the holder has, and is left out when it has neither. What is refused is unchanged.

### The IPv6 CSV preview counts the lines of your file

A row after a quoted note with a line break, or after a blank line, was reported under the number of the record and not the line. It is now the line the row starts on. When two rows spell one address two ways, the earlier one was dropped without being listed; it is now listed with the line that replaces it.

### Readable in the light theme

"Static" on the overview measured 2.4:1 and "Planned" about 4.2:1. Both, and the "unmanaged" badge and the subnet page's static and planned counts, now use the theme's own ink colors for text.

## [1.10.1] - 2026-12-26

Fixes from the pass on Jen 7.4.0-beta.4, which tried IPAM Lite against real Kea daemons and in a browser. There is no migration, `plugin_api` stays 3 and `requires_jen` is 7.4.0. Update Jen first, to 7.4.0-beta.5: that release is the one that keeps the holder of a global reservation from accounts that may not see it.

### Who sees a global reservation

A global Kea reservation belongs to no subnet, and who holds it is for an account that sees every subnet. IPAM showed its name, DUID or MAC and address to an account or API key limited to some subnets, on the prefix page, its CSV export, `GET /api/v1/plugins/ipam/prefix/<id>` and the IPv4 subnet page. Jen now leaves the holder out of what it hands such a caller, and IPAM shows the address as **Reserved (not shown)**: it still counts as taken, with no name, DUID, MAC or link, and the refusal to mark it static or planned reads the same whatever client is typed. A lease on the same address is the subnet's own and is still shown. An IPv6 conflict alert that a channel limited to a subnet receives carries no hostname, MAC or DUID of a global reservation's holder.

### A client is not in conflict with itself

A reservation by DUID, the ordinary IPv6 one, carries no MAC, so an entry that named the client by MAC was read as another client's: an alert, a row marked Conflict, and a save refused. The reservation is now joined with the lease of the same DUID on the address, and the MAC inside a DUID-LL or DUID-LLT counts when it matches. Where one side has only a MAC and the other only a DUID and nothing ties them, there is no conflict and the save is allowed. A different client's address is still a conflict.

### Older copies of other plugins

A copy of DNS Sync before 1.3.3, Host Watchdog before 1.3.2 or Network Discovery before 1.5.0 reads IPAM's IPv6 entries as entries of the IPv4 subnet with the same number. While one of them is running, adding or editing an IPv6 entry and importing into a prefix are refused with a sentence that names the plugin and the version it needs. Deleting an entry is still possible.

### Smaller fixes

- The IPv6 entry form keeps what was typed when a save is refused, including for an address outside the prefix.
- The IPv6 CSV preview names every row it skips and why.
- Saving an empty note on an address that has no entry says that nothing changed, not that it was cleared.
- The search looks only in the caller's subnets before it takes its newest matches, and a text with a colon or a hyphen is matched as written (only whole bytes of hex are looked for inside a DUID).
- An IPv4-mapped IPv6 address (inside `::ffff:0:0/96`) is refused at every write: it is written differently by different Python releases.
- On a phone the address of a prefix row comes before its buttons and "Recent changes" no longer widens the page; the word Static is readable in the light theme.
- On a Jen 7.4.0 beta that does not yet have the names the IPv6 pages need, the IPv6 section is absent where 1.10.0 answered 500. The version check compares X.Y.Z and cannot require a particular beta.

## [1.10.0] - 2026-12-25

IPv6, as a prefix view. With IPv6 on in Jen, IPAM Lite shows each IPv6 subnet as a prefix: its address pools, its prefix-delegation pools and a list of what is known in it. It never draws an IPv6 subnet as a grid and never walks one: a /64 holds 2^64 addresses, and every size on the page is arithmetic. With IPv6 off in Jen, IPAM Lite is what 1.9.0 was: no IPv6 section, no IPv6 link, and every IPv6 address of the plugin answers 404, as Jen's own IPv6 pages do. The plugin needs Jen 7.4.0 (`requires_jen`), whose plugin API has the IPv6 names it uses; `plugin_api` stays 3. There are thirteen migrations, 17 to 29. Update Jen first, to the 7.4.0 release this version is bundled with: the version check cannot tell an earlier 7.4.0 beta, which does not have those names, from a later one.

### The prefix view

The overview has a section **IPv6 prefixes** with a card for each IPv6 subnet the account may see: the prefix length, how many address pools and prefix-delegation pools kea-dhcp6 has for it, and how many addresses in it are leased, reserved, static, planned or in conflict. The whole section costs three reads however many subnets there are: Kea's IPv6 leases once, its IPv6 reservations once, IPAM's IPv6 entries once. A read that did not answer shows as "not read", never as zero.

A card opens the prefix page. It shows the address pools with their sizes and the prefix-delegation pools with how many prefixes of the delegated length each holds (a number while it is short, a power of two above that), and says "Not read" when kea-dhcp6 did not answer for its configuration. Below is the list: one row for each address Kea reserves, each address a client holds a lease on, each delegated or reserved prefix, each entry of your own, and the DNS servers and Kea servers the subnet's configuration names. A row shows the hostname, the client (its MAC and its DUID, as far as Kea knows them), your label, owner and notes, whether the address lies in a pool, and Investigate for the client. The list can be searched by a fragment of the address, the DUID (with or without colons), the hostname, the MAC, the label or the owner, and filtered by status. An address typed in any spelling finds its row. At most 1,000 rows are drawn; the page says how many more there are, and the CSV export holds every row.

### Entries, and what a conflict is

An admin can add, edit and delete an entry for an address inside the prefix: static, planned, or a note, with a label, an owner, a hostname, notes, and the client the address is for, as a DUID or a MAC. An address outside the subnet's prefix is refused, and so is text that is not a plain IPv6 address (a zone index, a prefix length). An address is stored in one spelling, the compressed lower-case one, so `2001:DB8::0:5` and `2001:db8::5` are one entry, and a second save updates the first.

IPv6 gives a conflict a better rule than IPv4 could have, because an entry can say which client it is for. An entry that names its client is in conflict with a reservation or a current lease of a different client on its address, and never with what that client itself holds. An entry that names nobody keeps the IPv4 rule: a lease on the address is a conflict unless Kea also reserves the address. Marking an address static or planned while a reservation or a lease holds it is refused, unless the entry carries that reservation's or that lease's own DUID or MAC. As with IPv4, a save reads before it writes, and a read that does not answer refuses the save and writes nothing.

The periodic conflict check covers IPv6 with the same two rules it keeps for IPv4: an alert only for a conflict whose tracking row was committed, and a tracking row dropped only for a family that was read in that run. An IPv6 conflict's alert and Timeline event carry the IPv4 subnet the IPv6 subnet is paired with, since a channel's subnet scope is IPv4 ids; for an unpaired IPv6 subnet a channel limited to some subnets does not get the alert.

### CSV, search and the JSON API

**Export CSV** on a prefix page writes the list with `family` as its first column (6 on every row) and a `duid` column. The import on the same page takes that file, a Netbox IP Addresses export or any CSV with an address column, shows a preview, and saves on confirmation. Rows that are not an IPv6 address inside the prefix, rows of a prefix, and rows a file marks as family 4 are skipped; two spellings of one address in a file are one row. The IPv4 export is byte for byte what it was (no `family` column), an IPv4 file imports as before, and a file that marks its rows as family 6 imports nothing into an IPv4 subnet.

Jen's global search finds IPv6 entries by label, owner, hostname, address or DUID. A result is offered for an IPv6 subnet only to an account that sees every subnet or the IPv4 subnet it is paired with.

`GET /api/v1/plugins/ipam/prefix/<subnet6_id>` answers the prefix view as JSON. `GET /api/v1/plugins/ipam/entries` takes `family=6`, and `POST /api/v1/plugins/ipam/entries` takes `"family": 6` with an optional `duid`; without `family` both are the IPv4 routes they were. A key limited to some subnets is judged by Jen's IPv6 rule for keys (403 for a subnet that is not the key's), `family` values that are neither 4 nor 6 answer 400, and family 6 answers 404 while IPv6 is off in Jen.

### Access

Every IPv6 route judges the subnet with Jen's IPv6 access rule (`can_access_subnet6` for an account, `api_key_can_access_subnet6` for a key). An IPv6 subnet id and an IPv4 subnet id are two numberings: IPv6 subnet 1 is not IPv4 subnet 1, an account allowed one is not thereby allowed the second, and every row IPAM stores carries its family. A subnet that does not exist and one that is not the account's answer 404 alike.

### Migrations 17 to 29

One statement each. The entries, the history and the conflict state get a `family` column (4 for every row that existed) and an `ip` wide enough for an IPv6 address; the entries get a `duid` column; the entries and the conflict state get a unique key that includes the family, added before the old key is dropped. The unmanaged-subnet table's `cidr` and `gateway` are widened too; unmanaged subnets themselves stay IPv4 only in this release. A migration that was interrupted re-runs: Jen's runner reads "already there" as done.

### What is not in this release

Unmanaged IPv6 subnets, an IPv6 "next free", an IPv6 Mark Range and an IPv6 Netbox-shaped export are not built. The card IPAM adds to Jen's Investigation page reads IPv4 entries only. Network Discovery reads IPAM's entries by subnet id without a family until its own next release; it scans IPv4 subnets only, so an IPv6 entry whose subnet id equals an IPv4 subnet's could be offered to it as a row that matches no scanned address.

This version needs Jen 7.4.0.

## [1.9.0] - 2026-12-05

IPAM Lite reads Kea's leases and reservations through Jen (7.3.0) and no longer from Kea's MySQL tables itself. It asks Jen for the current leases of a subnet and for Kea's reservations, and Jen answers the same wherever Kea keeps them, so the plugin now works where Kea keeps them in PostgreSQL, in a lease file or in its configuration file. On an install whose Kea uses MySQL it also sees reservations kept in Kea's configuration file, which it could not see before. What counts as a current lease is Jen's one definition, as before; the plugin no longer spells it.

A read that fails still fails the way it did: a page shows no leases and no reservations, and the API and the actions that must not guess still refuse with their message. A reservation no longer carries Kea's own row number, which exists only in MySQL; nothing in the plugin's pages used it.

The plugin needs Jen 7.3.0 (`requires_jen`), and its manifest now says it works with the SQL and API stores of Kea (`kea_stores`). Its own tables and every migration are as they were. The harness stands in for the two reads Jen answers, and a new check holds that the plugin's source names none of Kea's tables.

## [1.8.6] - 2026-11-23

Three changes to the subnet page, from the executing pass on Jen 7.2.0-beta.6 (BI12) and the reading of that release's notes against its pages (C5, C7). Only the template changed: `plugin.py`, `requires_jen` (5.68.0), `plugin_api` (3) and every migration are as they were.

### Fixed: one long name pushed the address table off the page (BI12)

A table gives a column the room of its widest piece of text that cannot be broken, and a hostname is one such piece. On a window 1,100 px wide a lease with a hostname of 84 characters made the address table 137 px wider than the page, and 209 px at 1,024 px: the whole page scrolled sideways and the buttons at the end of every row were off the screen. A device with a name that long, in the Device column, did the same and more (547 px at 1,100 px, and 207 px at 1,440 px). 1.8.5 gave the page the wide column, which helped a wide screen and not these.

A row's name (its label, or its hostname) and its device's name are now each one line, cut with an ellipsis at the width its column has, and the whole name is in the tooltip, the way Jen's own lists of leases, reservations and devices write a name since 7.2.0-beta.6. With room a name is shown whole, up to 48 characters. The rule is in the page's own style, so it holds on an older Jen too, which has no such rule of its own. In a real browser the page now scrolls sideways by 0 px at every width tried from 1,920 px down to 390 px, with the long hostname and with the long device name. No column was given a width: the table is as wide as it was, and the room the long name no longer takes goes to the other columns. On a phone, where a row is a card, a long name wraps as before. The device's maker, which stood in brackets after its name and could wrap to a second line, is now part of that one line.

### The page: the dialogs' buttons say Clear and Delete, and two fields leave what is typed alone (C5, C7)

"Clear all notes and labels for this IP?" and "Delete this unmanaged subnet and ALL its IPAM entries?" each had a button that said "Confirm". They say "Clear" and "Delete", on every Jen this plugin runs on: Jen's dialog takes a label from a page's script since before 5.68.0.

The Hostname and MAC Address fields of the entry dialog now tell a phone's keyboard not to capitalize or spell-check what is typed, and the MAC field not to complete it either: the attributes Jen's own host name and MAC fields carry.

### The harness

`tools/test_plugin.py` reads the template for the clip rule and its phone rule, for the two cells that use it with the whole name in the title, that no column was given a width, for the two labels and for the fields' attributes. The widths above were measured in Chromium against a running Jen 7.2.0-beta.6 with a real database, before and after.

## [1.8.5] - 2026-11-22

One fix from the executing pass on Jen 7.2.0-beta.5 (BH9), and the changes to IPAM's two pages that came out of the look over Jen's pages on that release (V52, V54, and that report's additions 4 and 11). `requires_jen` (5.68.0), `plugin_api` (3) and every migration are unchanged.

### Fixed: a save on an unmanaged subnet names the read that failed (BH9)

The 1.8.4 entry below says that when IPAM's own entries cannot be read, a save is refused with *Could not read IPAM's own entries - nothing was changed. Try again in a moment.* On a subnet Kea serves that was true. On an unmanaged subnet it was not. Such a subnet has no leases and no reservations to check an address against, so the save read nothing before it wrote; with IPAM's table unreadable the write itself was the statement that failed, and the answer was *Could not save the entry; the details are in Jen's log.* Nothing was stored in either case, but the same fault gave two different sentences, and only one of them said which table to look at.

A save that marks an address Static or Planned now reads IPAM's entries first on both kinds of subnet, the way an import always has, and a read that does not answer refuses the save with the 1.8.4 sentence before anything is written. Kea is still not asked about an unmanaged subnet. A write that fails after the read answered keeps *Could not save the entry; the details are in Jen's log.* A save that only adds a note, with the status left at Available, decides nothing from the entries and reads none, on either kind of subnet, so there a failure is still the write's.

### Added: the overview says what to do first (the look-over's addition 11)

A person who had just installed IPAM Lite opened a page of subnet cards under the line *IP address space across all subnets.*, with nothing that said the cards open, what to do on one, or that IPAM would alert on anything. While IPAM holds no entry and no unmanaged subnet, the overview now opens with a **Getting started** card of three steps: open a subnet Jen already knows from Kea and mark an address Static or Planned there, or add an unmanaged subnet (the card carries the page's own **Add Unmanaged Subnet** button for an account that may use it); what IPAM then shows by itself, which is every address of the subnet with Kea's leases and reservations beside the entries you add; and where the conflict alert is set, with a link to Settings - Alerts for an admin.

The card goes away with the first entry or the first unmanaged subnet. It is decided from what the page had already read, so no new query runs. If the entries of any subnet on the page could not be read, the card is not shown: a table that did not answer is not taken for an empty one. With no subnet at all, the card takes the place of *No subnets available.* for an account that may add an unmanaged subnet; everyone else still gets that sentence.

### Changed: one way back from a subnet's page, and room for its table (addition 4, V54)

The subnet page had an **← All Subnets** button at the end of its row of buttons, where on a phone it took a line of its own. The page now has one link back, **← IPAM Lite**, as its first element above the title, and the button is gone. The page also tells Jen that it is a table page: Jen 7.2.0-beta.6 lets such a page grow to 1,800 px on a wide monitor, and an older Jen ignores the request.

### Changed: button labels and the gap between subnet cards (V52)

Every button on the subnet page now reads in Title Case and names what it acts on: **Next Free: 10.0.0.5**, **Mark Range** (was *Range…*), **Import Addresses** (was *Import*), **Export CSV** and **Export Netbox CSV** (were *CSV* and *Netbox CSV*), **Save Entry** (was *Save*), **Clear All Notes** and **Apply to Range** (was *Apply*). What each does is unchanged, and the notices on the page still call the feature Next free.

On the overview the rows of subnet cards were 32 px apart and the columns 16 px, because each card brought Jen's own 16 px bottom margin on top of the grid's gap. The gap is now 16 px both ways, as on Jen's own pages.

## [1.8.4] - 2026-11-21

Three fixes from the executing pass on Jen 7.2.0-beta.4 (BG1, BG6, BG7), and one sentence of the 1.8.3 entry put right (BG9). `requires_jen` (5.68.0), `plugin_api` (3) and every migration are unchanged.

### Fixed: a conflict on a client whose hostname holds `&` or `<` is announced on Telegram and Pushover (BG1)

The conflict alert is an HTML message: its default template starts with `<b>`. The subnet's name, which an operator types, and the lease's hostname, which the device itself chooses, went into it as they were. Telegram and Pushover refuse a whole message that does not parse as HTML, so a conflict on a lease whose hostname was `AT&T <hotspot>`, or in a subnet named `Lab & <one>`, was never announced on those two channels. The check records a conflict as announced once it is stored and does not send it a second time, so that conflict stayed silent there for as long as it lasted.

The subnet's name, the designation and the hostname are now escaped before they go into the alert, so the message reads `AT&amp;T &lt;hotspot&gt;` in its source and `AT&T <hotspot>` on the phone. Jen 7.2.0 has a function for this and the plugin uses it; on an older Jen the plugin does the same escape itself. The address and the MAC are not escaped, and the Timeline event, which is not HTML, keeps the names as typed. This is the fix Host Watchdog 1.1.4 made for its own alerts.

### Fixed: a refusal names the read that failed (BG6)

Since 1.8.3 a save, an import and the API refuse to decide anything from a lookup that did not answer. There was one sentence for that, and it named Kea: with IPAM's own table unreadable and Kea answering, a save was refused with *Could not check Kea's leases and reservations - nothing was changed*, which sends a person to look at the wrong database.

There are now two sentences. When Kea's leases and reservations could not be read, the refusal is the one it was. When IPAM's own entries could not be read, a save and an import are refused with *Could not read IPAM's own entries - nothing was changed. Try again in a moment.*, and the API's save and next-free routes answer 503 with *IPAM's entries could not be read*, the sentence the entry list already used. The conflict check's log line names the read that failed in the same way. Nothing is written in either case, as before. A range action reads Kea only, so its refusal is unchanged.

### Fixed: the subnet page says when IPAM's own entries could not be read, and offers no Next free (BG7)

The subnet page reads two things: Kea's leases and reservations, and IPAM's own entries. 1.8.3 taught it to say so when the first could not be read. When the second could not be read the page still opened with no notice, drew every static and planned address as available or as a plain lease, and showed a Next free button that could name an address that is static or planned. A save from there was refused, so nothing wrong was stored, but the page itself was wrong and did not say so.

The page now opens with a notice: *IPAM's own entries could not be read, so this page shows Kea's leases and reservations only and Next free is switched off. Try again in a moment.* No Next free button is shown in that state. On an unmanaged subnet, which has no Kea leases, the notice says the page shows no entries. The overview's counts, the CSV export and the view of every address still read the entries the way they did.

### Corrected: what 1.8.3 said about opening a collapsed run (BG9)

The 1.8.3 entry below is headed "no link opens more than 256 addresses of a collapsed run". The true statement is narrower. Each of `?ip=` (or `?at=`) and `?expand=` opens at most 256 addresses of the run it names, plus a remainder too short to collapse, which is up to three more. A URL made by hand that carries both, naming two different runs, opens both of them. The page itself never builds a link that carries both. No code changed for this.

## [1.8.3] - 2026-11-20

Five fixes from the audit of 1.8.2 (IPAM-1, IPAM-2, IPAM-4, IPAM-5, IPAM-6), and one row of it checked and left alone (IPAM-3). `requires_jen` (5.68.0), `plugin_api` (3) and every migration are unchanged.

### Fixed: one run with the Kea database away no longer announces every conflict again (IPAM-1)

The conflict check runs every fifteen minutes, announces a new conflict once, and forgets a conflict that has ended so that a recurrence is announced again. When Kea's database did not answer for one run, the read came back empty, the check took that as "no conflicts anywhere" and forgot all of them, and on the next good run every conflict that had never gone away was announced a second time, with a second Timeline event. A conflict is now forgotten only in a subnet whose leases, reservations and entries were read in that run. A run that could read no subnet at all, or found Jen's subnet list empty, forgets nothing.

### Fixed: a conflict alert is sent only after its record is stored (IPAM-2)

The alert and the Timeline event were sent in the middle of the database transaction that records the conflict as announced. Any statement after that which failed, the commit included, undid the record, and the same conflict was announced again on every run for as long as the failure lasted. The check now records every new conflict, commits, closes the connection and only then sends the alerts and events. If the commit fails nothing is sent, and the next run finds the conflict and announces it once.

### Fixed: when Kea's leases cannot be read, nothing is decided from an empty answer (IPAM-5)

The same empty answer reached everything that decides something from it. With Kea's database away, the next-free API answered 200 with the first address of the subnet even when a lease held it; saving an entry, a range action, an import and the API's save skipped the check that a lease or a reservation already owns the address; and the subnet page drew every address as available.

Now a save, a range action and an import are refused with *Could not check Kea's leases and reservations - nothing was changed. Try again in a moment.* and write nothing. The three API routes answer 503 with a sentence and no address or entry list. The subnet page still opens, on IPAM's own entries, with a notice that Kea's leases and reservations could not be read and no Next free button.

### Fixed: no link opens more than 256 addresses of a collapsed run (IPAM-4)

Showing every address is offered up to a /22. Two other ways of opening a collapsed run had no limit: a link to one address (`?ip=`, `?at=`, used by search, the Investigation card, the address map and the page's own Next free button) opened the whole run that holds it, and so did `?expand=`. On a sparse large subnet one run is nearly the whole subnet, so Next free on an unmanaged /16 with a few entries answered with 65,534 table rows.

Opening a run now shows at most 256 of its addresses: around the address asked for, or from the start of the range asked for. What is left on either side stays a run, and opening that run shows the next 256.

### Fixed: the Investigation card no longer calls a reservation a conflict (IPAM-6)

For an address marked static or planned in IPAM that is also a Kea reservation, the card said *held by a Kea reservation - IPAM flags that as a conflict* and turned the page's one-line answer into a warning. IPAM does not flag that: the subnet page shows the address as reserved, the counts hold no conflict and the periodic check leaves reservations out. Reserving in Kea an address you marked static is ordinary. The card now says *also a Kea reservation* and stays an ordinary card. A designated address held by a DHCP lease is still the warning it was.

### Checked and not changed: a large import at Confirm Import (IPAM-3)

The audit reported that an import inside the documented limits (2,000 rows, 2 MB) fails at Confirm Import with *413 Request Entity Too Large*, because the previewed rows travel back as one form field and the web framework refuses a form above 500,000 bytes. That was measured on Werkzeug 3.1.8. Jen requires Werkzeug 3.1.9 or later, which no longer applies that limit to this kind of form, and in Jen itself a 2,000-row import with a form of over a million bytes is confirmed and stored. Nothing was changed. Jen 7.2.0-beta.4 adds a test that puts a 2,000-row file through the real preview and confirm pages, so a change in the framework that brought the limit back would be seen.

## [1.8.2] - 2026-11-13

### Changed: the address map is redrawn

The map of 1.8.0 stretched its cells to fill the card. On a wide screen each cell was a 40 px square, a /23 was taller than the screen and pushed the table off the page, and every address in a DHCP pool wore a heavy outline that was the loudest thing on the page. The redesign is the maintainer's: put the last octet in the box, and mark where each /24 starts.

- **The last octet is in the cell.** A cell reads `49`, not a blank square to be clicked and found out. Still 32 to a row, and a row always starts on a multiple of 32: the network and the broadcast address are not hosts and are drawn as gaps, so `.32` sits under `.0` and `.64` under `.32`.
- **A heading at the start of each /24.** A /23 at 10.10.10.0 is drawn as two blocks, headed `10.10.10.0` and `10.10.11.0`; a /22 is four. A subnet inside one /24 has one heading, its own first address.
- **A cell is 20 px tall whatever the width of the card.** The /23 that was 740 px tall is about 400. In a card narrower than 860 px the rows are 16 cells, so the numbers stay readable on a tablet and on a printed page; on a phone (below 480 px) the map is hidden, as before.
- **A pool is a tint.** A free address inside a DHCP pool has a soft tint of the primary color and no outline; a used one shows its status color alone. The legend's key reads "Available, in a DHCP pool".
- **Free addresses are quiet.** An available cell is the plain surface with a muted number, so the colored cells carry the picture.

A click still finds the address's row, `?at=` still expands a collapsed run, and the /22 ceiling stands. `plugin.py` gains `_map_blocks` (pure) and each cell an `octet`; `requires_jen` (5.68.0), `plugin_api` (3) and every migration are unchanged, nothing stored changes and no new query runs.

## [1.8.1] - 2026-11-13

### Fixed: a printout keeps the address map

1.8.0 hid the address map with `@media (max-width:479px)`. A width query that does not name the screen is also asked of a printed page, so a narrow print layout would have dropped the map. The rule is now `@media screen and (max-width:479px)`: it hides the map on a phone-width screen and nowhere else. Jen's own tree holds every width query to this (`tests/test_print.py`), and that test is what found it when 1.8.0 was bundled. The plugin's harness now holds the plugin to the same rule, over every template, script and stylesheet it ships and over `plugin.py`, so the next one is found here. Nothing else changes: `requires_jen` (5.68.0), `plugin_api` (3) and every migration are as they were.

## [1.8.0] - 2026-11-13

The subnet page gains an address map. `requires_jen` (5.68.0), `plugin_api` (3) and every migration are unchanged; nothing stored changes and no new query runs.

### Added: the address map

The subnet page's counts and its bar say how full a subnet is. Nothing on the page said where: whether the pool is tight or the static range is, whether the free space is one block or fragments, whether a planned range sits where leases land. Between the counts and the search box there is now a grid, 32 addresses to a row, one cell per host address. A cell carries the color the bar already uses for its status (dynamic, reserved, static, planned, infrastructure, conflict; an available address is the plain surface), a cell inside a DHCP pool has a heavier outline, and the legend under the grid names each one. A /24 is eight rows, a /23 sixteen, a /22 thirty-two.

Click a cell and the table shows that address: the search box and the status filters are cleared so the row is on the page, the row is marked and scrolled to. An address inside a collapsed run of available addresses has no row yet, so its cell is a plain link (`?at=<address>`): the page comes back with that one run expanded and the row marked. This is the one thing the table could not do before without the search box or Next free. `?at=` only finds a row; it never opens the edit dialog, which stays `?ip=`'s.

The map is drawn for a subnet up to a /22 (1,022 cells), the same ceiling as "show every address" and for the same reason; a larger subnet shows the page as it was. It is hidden on a screen narrower than 480 px, where a cell would be too small to touch, and it has no hover readout in this release. The cells are built from the leases, reservations and entries the page had already loaded for its counts.

### Fixed: the address history request renews the idle notice

The edit dialog loaded an address's history with the browser's bare `fetch`. Jen's idle notice (5.70.0) reads the session deadline from every reply that goes through `jenFetch`, so this one request renewed the session on the server while the page went on counting down to the old deadline. It goes through `jenFetch` now, which every Jen this plugin runs on defines.

### Changed: American spelling

`utilised` on the subnet page reads `utilized`; the README's feature list and the comments in `plugin.py` follow. Earlier entries of this file are left as they were written.

### Tested

`tools/test_plugin.py`: the cell list for a /24 with one address of every status (status, class and order per cell; identical statuses to the table's own space; the same cells from the "show every address" path), the ceiling (a /22 drawn, a /21 not, a /30 two cells), the route (`?at=` expands the run that holds the address and leaves `open_ip` alone; an address outside the subnet, the network address, the broadcast address and junk are dropped), and the page rendered through the real Jinja: 254 cells, each a named link with no inline style and no `title`, the map between the counts and the search box, the legend on a Kea and on an unmanaged subnet, no map above the ceiling, the stylesheet order that lets a status color beat the cell's own background, and no bare `fetch` in the template.

## [1.7.3] - 2026-10-12

A viewer is no longer shown controls the plugin will refuse. `requires_jen` (5.68.0), `plugin_api` (3) and every migration are unchanged, and no route, query or stored value changes.

### Fixed: the subnet page showed its write controls to a read-only account

IPAM's five write routes (`save_entry`, `delete_entry`, `range_action`, `import_preview`, `import_commit`) refuse a viewer, and the plugin's own comments say the templates hide the buttons from one. They did not: the subnet page printed Range, Import, the per-row edit pencil and the Create Reservation link to everyone, so a viewer clicked a control and was told "Viewers can look at IPAM but not change it." (or, for Create Reservation, was sent to a Jen page only an admin may open). An independent review of the rendered pages as a viewer account found it. The page was only ever as honest as one `is_admin` variable, which gated the unmanaged Delete Subnet button and nothing else.

The subnet route now hands the template two answers computed with the SAME predicates the routes use, not a second opinion about the role: `can_write` is `is_admin_or_above()` (exactly what `_require_write` asks) and `can_manage_unmanaged` is `_can_manage_unmanaged()` (exactly what `add_subnet` and `delete_subnet` ask, so an admin whose account is limited to some subnets no longer sees a Delete Subnet button the route would refuse). Everything a write needs is wrapped in `can_write`: the Range and Import buttons, the edit pencil on every row, the Create Reservation link, the edit, range and import modals, the hidden clear form, and the script that wires them. The script is gated with the controls it binds, so a viewer's page does not run code that reaches for an element that is no longer there. The overview page already gated Add Unmanaged Subnet and its modal by `can_manage_unmanaged`, and the import preview is only ever rendered by a route that has refused a viewer first, so neither changes.

A viewer keeps every read control: the search box, the status filters, expanding a run, Next free, both CSV exports, Recent changes, the View Lease and View Reservation links and the Investigate link on every row that names a client. An admin's page is unchanged. One thing a viewer no longer sees is the per-address history that used to load inside the edit modal; the subnet's Recent changes list and the history CSV remain.

### Tested

`tools/test_plugin.py` renders `subnet.html` and `index.html` through the real Jinja as a viewer, an admin, a subnet-scoped admin and a superadmin, and asserts every write control above is absent for the viewer and present for the admin, that no script reaches for an absent control, that Delete Subnet follows `can_manage_unmanaged` and not the role alone, and that the read controls and Investigate links stay. It also calls the real `subnet_detail` and `index` routes as each role and checks the two variables they hand the page.

## [1.7.2] - 2026-10-12

Cleanup; no change to what is shown or stored. `requires_jen` (5.68.0), `plugin_api` (3) and every migration are unchanged: the helpers this release imports (`is_admin_or_above`, `safe_row`) are exported by `jen.plugin_api` in 5.68.0, the oldest Jen this plugin runs on.

### Changed: two copied helpers are Jen's

The plugin carried its own `_is_admin` (a call to `is_admin_or_above` with a fallback to reading `current_user.role` for a Jen that did not export it) and `_safe_row` (the CSV formula guard, with a hand-written fallback for a Jen without `safe_row`). Both fallbacks were dead code at this plugin's floor, and a private copy of a security guard is the kind that drifts, so the pages now ask `is_admin_or_above()` and the three CSV writers call `jen.plugin_api.safe_row` directly. The harness now proves an export of a hostname that starts with `=` comes out as text. `_require_write` is deliberately **kept**: the shared `plugin_api.require_write` decorator builds its redirect from an endpoint name alone, and a refused viewer here is sent back to the subnet page they posted from, which needs the route's own `kind` and `subnet_id`; replacing it would have changed where that person lands.

### Changed: the bar-width stylesheet is defined once

`index.html` and `subnet.html` each carried the same nine lines: the generated `.ip-w0` to `.ip-w100` width classes and the six `.ip-seg-*` colours, byte for byte. They now live in `templates/ipam/_bar_widths.html` and both pages `{% include %}` it inside their own `<style>` block. Rendering both pages before and after, the `<style>` block is byte-identical and the index page's whole output is identical.

### Added: Investigate on every row that names a client

An address row on the subnet page now carries Jen's Investigate action (the shared `investigate_link` macro), given the row's MAC, or its address when a dynamic, reserved, static, planned or conflict row has no MAC (a Kea identifier that is not a MAC, and an available address, get none). The import preview shows the action beside each MAC it is about to import.

### Documented, not changed

A released migration is never edited again, so these two are explained here and in the README instead. **Migration 1** was edited after it was released (in Jen 5.28.2, the release that made plugin migrations portable to MySQL 8): its `CREATE TABLE` lost the `UNIQUE` on `ip`, because migration 8 drops that index and a fresh install would otherwise create it to drop it a moment later. **Migration 8** (`DROP INDEX ip`) therefore fails on a fresh install with error 1091, which Jen's migration runner records as the change already being in effect (as it does for 1060 and 1061); an install that predates the edit still had the index and loses it there. `ipam_static_entries.created_at`, `ipam_subnets.created_at` and the `ipam_conflict_state` timestamps are written and never read; the README says so and nothing is dropped. `_normalize_mac` stays as a thin wrapper because blank is fine here and garbage is an error, where `plugin_api.normalize_mac` answers `None` for both.

## [1.7.1] - 2026-10-07

Requires Jen 5.68.0 (a 5.68.0 beta satisfies it); the constant this release uses is exported by Jen 5.68.0-beta.18 and later.

### Fixed: the address space's active leases

The address space already treated only an unexpired lease as in use, but spelled the test itself. It now uses Jen's one definition of a current lease, `ACTIVE_LEASE4` (state 0 AND not past its expiry), exported through `jen.plugin_api`, so a change to what "current" means reaches IPAM too; the harness proves the query asks for it and that the plugin never spells the predicate itself. Behaviour is unchanged.

## [1.7.0] - 2026-10-04

Requires Jen 5.68.0 (a 5.68.0 beta satisfies it): this release registers an **investigation provider**.

### Added: what IPAM says about its address, on Jen's Investigation page

Jen's Investigation page (`/client`) now has a "What else Jen knows" section on its Overview, and this plugin
contributes one card to it: for each address the client holds (a lease, a reservation, the address the page was opened
on), IPAM's own entry on a Kea subnet — static, planned, or merely annotated with a label or an owner — and whether this
client is the one it was designated for, by the entry's MAC or hostname when it names one. A static or planned address the
client holds by lease or reservation is the conflict IPAM already flags in its own periodic check, and an address
designated for a different MAC or hostname is its neighbour, so either makes the card a "Needs a look" one and its
sentence joins the Investigation page's one-line answer. An address IPAM has no entry for adds no card.

The caller's subnet scope is in the query, before its limit, so a restricted caller never receives an entry from a subnet
outside the set Jen handed over; unmanaged subnets are not read (their ids are a separate numbering space from Jen's and
cannot be compared with the caller's scope). The next-free address stays on the subnet page, which the card links to.
`requires_jen` moves to 5.68.0 because the hook does not exist before it.

## [1.6.6] - 2026-09-30

The subnet page's Create Reservation link sent `subnet=`, a parameter name
Jen's `add_reservation()` route never read — so the form opened with
whatever subnet happened to be first in the select, not the one this entry
actually belongs to (Jen 5.66.0-beta.8, Q110, closes it Jen-side too:
`subnet=` is now accepted as an alias, and the route falls back to the
address's own CIDR and the MAC's known subnet when nothing is passed at
all). Fixed here at the source: the link now sends `subnet_id=`, matching
the route's canonical parameter, and every value on it — the address, the
subnet id, the MAC — is URL-encoded.

## [1.6.5] - 2026-09-27

Test-only follow-up to 1.6.4: no code change. The round's own harness never actually measured the
/16 detail page's lazy-build against the scale it was fixed for — `tools/test_plugin.py` now
builds `_build_rows_lazy`/`_next_free_lazy` against a real `/16` (65,536 addresses) with 500
addresses occupied, a realistically populated subnet, and times both. Measured on the harness's
own machine: `_build_rows_lazy` in ~4ms, `_next_free_lazy` in under 1ms — both comfortably inside
the 200ms budget the original finding named, and the collapsed row count (~1,000) stays
proportional to what's occupied rather than to the address space itself.

## [1.6.4] - 2026-09-27

Jen's Q100 sweep: every bundled plugin moves onto the small helpers Jen 5.65.10 added, and this is the
first of them to also carry its own performance work, since IPAM was the plugin most exposed to a large
subnet.

### Changed: onto Jen's shared helpers

The MAC check, the search-LIKE escaping and the subnet-not-found check now delegate to
`jen.plugin_api.normalize_mac` / `like_pattern` / `assert_subnet_access(notify=)` instead of carrying
their own copies. Requires Jen 5.65.10.

### Fixed: the detail page, export and next-free materialised the whole subnet first

Every one of them built a Python dict for every host address before doing anything else - `[str(h) for h
in network.hosts()]` - so a Kea /16 (65,534 addresses) cost roughly a second and tens of megabytes on
every detail-page load, every CSV export and every "next free" click, even though the page then collapses
almost all of that into a handful of run rows. The detail page's default (collapsed) view is now built
from the addresses that actually have something to show - a lease, a reservation, an infrastructure
address, or an entry of its own - with the ranges between them turned into run rows directly from the
pool boundaries, never enumerating an address that will only ever read "available". Next-free walks the
subnet lazily and stops at the first free address outside every pool, instead of composing every address
first. CSV export streams one row at a time. Showing every address (`?all=1`) still exists, exactly as
before, but only up to a /22 (1,022 hosts); above that it is refused with a message rather than building
or rendering tens of thousands of rows. A Kea subnet larger than a /16 - the same cap unmanaged subnets
have always had - now gets the same refusal on the detail page and on export that an oversized unmanaged
subnet already got when someone tried to add it.

### Fixed: the global search filtered after its own twenty-row limit

Registered as a Jen search provider, IPAM's own query took the newest twenty matches across every subnet
and let Jen's own re-filter drop the ones outside the caller's scope afterward - a restricted caller whose
only match was the twenty-first newest row, behind twenty matches in a subnet they cannot see, got no
results at all. The caller's own subnet scope is now part of the query itself, so the limit applies to
what they may actually see.

### Fixed: the JSON API accepted a status it then silently changed

`POST /api/v1/plugins/ipam/entries` took an unrecognised `status` value and saved the entry as `static`
anyway, the most consequential of the two designations, with a 200 response that gave no sign anything had
been substituted. An explicit status that is not `static` or `planned` is now a 400. A non-object body (an
array, a string, a bare number) is a 400 instead of reaching `.get` and raising, and a non-string `mac` is
a 400 instead of raising inside the MAC parser.

### Fixed: importing a CSV could overwrite a live lease or reservation

The single-entry save form and the JSON API already refuse to newly mark an address static or planned
when a Kea lease or reservation already holds it; the CSV/Netbox import path did not carry the same check,
so an imported row could silently take over an address DHCP was still using. It is checked now, and a
blocked row counts toward the "skipped" total the import reports.

### Changed

- `tools/test_plugin.py` checks that the collapsed detail view (`_build_rows_lazy`) gives byte-for-byte
  the same rows the old full-materialisation path did on the same fixture, that next-free's lazy and
  full-materialisation answers agree, that the search query carries the caller's own scope, that an
  oversized Kea subnet and an over-large `?all=1` are refused before anything is built, and that the
  streamed CSV's rows are the ones expected.

## [1.6.3] - 2026-09-26

The recurring pattern of this round, named as in every plugin release: a route decides access on one
thing and then acts on another. This release is the first deep audit of this plugin, and its main finding
is the opposite shape, a check that was correct and a lookup beside it that was not.

### Fixed: the JSON API answered every allowed call with a server error

`GET /api/v1/plugins/ipam/entries`, `POST /api/v1/plugins/ipam/entries` and `GET
/api/v1/plugins/ipam/next-free/<subnet_id>` (all added in 1.6.0) looked the subnet up through the same helper
the pages use, which asks the *logged-in user* which subnets they may see. A request carrying only a Bearer
key has no logged-in user, so for every subnet the key was allowed to use the call raised and Jen answered
500. Only the refusal path, a 403 for a subnet outside the key's scope, ever worked, and it runs before the
lookup, so it was the only thing anyone had tested. The API now decides access with the key's own scope
(`api_key_can_access_subnet`; a key with no scope reaches every subnet, a scoped key only its own, a missing
key nothing) and takes the subnet's address range from Jen's unfiltered subnet map. A scoped key still gets
the same 403 for a subnet that does not exist as for one it may not see. If you scripted against this API in
1.6.0 to 1.6.2 and gave up on it, it works now. The plugin's own check no longer patches the access helper
out of the way: it calls the three routes with no session at all, as the API is called, and expects answers.
Because it now uses `api_key_can_access_subnet`, the plugin requires Jen 5.65.2.

### Fixed: an address that only a global reservation holds could be handed out

Kea can hold a reservation that belongs to no subnet (a global one) and applies wherever its fixed address
falls. The plugin read reservations per subnet only, so a global reservation's address showed as available,
and "next free", the API, the range operations' skip list and the utilisation counts treated it as free. It
is now read with the subnet's own reservations, kept only when its address is inside the subnet, and a global
reservation in some other subnet is not counted in this one's total. "Active lease" now means what Jen means
everywhere else, state 0 and not yet expired; it used to be state 0 alone.

### Changed: the conflict check no longer builds every address of every subnet

Every fifteen minutes the conflict job composed the full address table of each Kea subnet (65,534 rows for a
/16) and asked the devices table about each lease and reservation MAC one at a time, although the check never
reads a device. A conflict is an address with a live lease, no reservation and a static or planned entry, so it
is now set arithmetic over the two Kea sets and the subnet's entries. It finds the same conflicts as the page
does (the harness checks the two agree) and asks the database for a handful of rows per subnet.

### Fixed: smaller findings from the same audit

- Marking an address static or planned when a DHCP lease or a Kea reservation already holds it is now refused
  with a message, in the edit form and in the API (409). The range action already skipped such addresses; the
  single-entry paths accepted them and the page then showed a conflict nobody had meant to create. An address
  that is already designated stays editable, so a conflict that arose the other way round can still be worked on.
- Deleting an unmanaged subnet also deletes its assignment history; the rows were left behind with nothing
  pointing at them.
- The per-address history endpoint flashed "You do not have access" and then answered 404 as JSON, so the
  message appeared on the next page the person opened. JSON routes no longer queue a flash.
- The global search treated `%` and `_` in the query as wildcards (a search for `10.0_1` matched `10.0x1`, and a
  lone `%` matched everything). They are literal now, and only Kea-subnet entries are selected in the query,
  where they used to be filtered after a limit of twenty.
- The status filter on the address page is written into its script with `|tojson`, not as bare text.
- The overview's hint no longer says the detail page collapses runs only above a /22; it has done so on every
  subnet since 1.6.1.

### Changed

- `tools/test_plugin.py` calls the API routes with no session and an unrestricted key and expects answers,
  checks a scoped key, a missing key and an unknown subnet, reads the Kea sets from a fake connection (global
  reservations in and out of the subnet, the expiry condition), and compares the conflict arithmetic with the
  per-address composition. Its stub `jen.plugin_api` now carries a faithful `api_key_can_access_subnet`.
- `tools/verify.py` fails a template that has a POST form with no `csrf_token`, the check Jen's own tests make.

## [1.6.2] - 2026-09-25

### Fixed: creating and deleting unmanaged subnets was open to any admin

An unmanaged subnet belongs to no Kea subnet, so who can *see* one is decided by whether the account can see every subnet, while who could *create* or *delete* one was decided by "is an admin" alone. A subnet-scoped admin could therefore add unmanaged subnets they would never be able to see, delete one by a guessed id, and read the names and CIDRs of hidden unmanaged subnets out of the overlap messages. Because the overlap check against Kea subnets ran over the caller's *own* subnets only, they could also create an unmanaged network overlapping a Kea subnet they cannot access. Adding and deleting an unmanaged subnet, and the "Add Unmanaged Subnet" button, now need an administrator who can see every subnet, and the overlap checks run over every Kea subnet Jen knows. The pattern this round names in every plugin: a route authorises on one thing (an "admin" role) and acts on another (an object the caller is not allowed to see).

### Fixed: raw exception text reached the browser and the API

A failed save, import, range action or subnet change put the database's own error message into the page, and the JSON API's entry save returned it in the response body. The details are now written to Jen's log and the caller gets a generic message. (A too-large upload still says so: that message is written for the user, not taken from an exception.)

### Changed

- `tools/test_plugin.py` now runs the add and delete routes with a subnet-scoped admin and an unrestricted one, checks the overlap runs over the full Kea map and that the refusal names nothing hidden, and checks the API's failure response.

## [1.6.1] - 2026-09-25

### Fixed: the subnet page rendered every address of a /24

Runs of available addresses collapsed into one row only on a /22 or larger
(`_COLLAPSE_PREFIX = 22`), so a /24 — the size nearly every subnet is — drew all
254 rows. On the CI phone capture that was a page 33,512 px tall (11,337 px on a
desktop), nearly all of it empty addresses. Runs now collapse at every prefix
length: a busy /24 with a handful of leases and static entries is around fifteen
rows. A run of fewer than four available addresses still shows as individual rows
(a summary row would be longer than the rows it replaces), `?all=1` still shows
every address, and clicking a run still expands just that run. The decision is one
small pure function (`_should_collapse`), and the harness now checks it at each
prefix length, checks that collapsing loses no address, and checks the
four-address floor.

### Changed

- Every remaining inline `style=` attribute is gone from the three templates. The
  usage-bar segments carry their width as a class (`ip-w0` … `ip-w100`, generated
  in the page's own `<style>` block, because the value is computed per render),
  modals use a class instead of `display:none;position:fixed;…`, and the four
  elements that start hidden and were shown by setting `style.display = ''` now
  toggle a class. `tools/verify.py` now fails a template that carries a `style=`
  attribute, so they cannot drift back.
- `tools/test_plugin.py` now calls the real `register(app)` against a stub that
  enforces Jen's two registration rules (an alert type id must start with the
  plugin's own id, a periodic job may not run more often than every five
  minutes). Watchdog and DNS Sync shipped unable to load because nothing ever ran
  `register()`; this harness predates that lesson and now applies it.

### Checked, not changed: the round's authorization pattern

The pattern named across this round's plugin releases — a route authorises on one
thing (a typed subnet id, or nothing for a by-id POST) and acts on another — is
not present here: every IPAM route, the JSON API included, checks the subnet it
acts on, and Jen's authorization matrix covers the plugin's client-facing routes.
No access rule changed in this release.

## [1.6.0] - 2026-09-23

### Sprite icons, a rowlist address table, an alert on new conflicts, a JSON API, and a search provider — built on Jen's plugin API v3

Every emoji in the two pages is now a sprite icon via Jen's own
`icon()` global, and the 187 inline `style="…"` attributes across
`index.html`, `subnet.html` and `import_preview.html` are gone — moved
into named classes in a page-local `<style>` block, following the same
convention Jen's own `tools/extract_inline_styles.py` uses (a Jinja-
driven width, or a `display:none`/`position:fixed` modal, stays
inline; everything else doesn't). The subnet detail page's address
table is now a `rowlist` with `data-m` on every cell, so it degrades
sanely on a phone instead of forcing horizontal scroll.

A new periodic job checks every Kea subnet every 15 minutes for
addresses designated static or planned that a DHCP client currently
holds — a conflict IPAM has always been able to *show*, but never
raised a finger about. The first time a given address is seen in
conflict it now sends an alert (a new `ipam_conflict` type, editable
like any core alert template under Settings → Alerts) and writes an
event Jen's Timeline and Client Investigation can see; a conflict that
resolves and later recurs alerts again, the same "new occurrence only"
rule Network Discovery uses for rogue devices.

Two more things a plugin author asked for: `GET/POST /api/v1/plugins/ipam/entries`
and `GET /api/v1/plugins/ipam/next-free/<subnet_id>`, authenticated the
same way Jen's own REST API is, scoped to whatever subnets the calling
key can see; and IPAM entries now show up in Jen's global search by
label, owner, IP or hostname, subject to the same subnet access every
other search result respects.

Requires Jen 5.57.0 (plugin API v3) — the alert-type registry, the
event bus, the row-action hook (a new "Open in IPAM" action on
reservation rows), API-key routes, and the search-provider hook all
shipped there.

## [1.5.2] - 2026-09-23

### Viewers were never actually read-only, and an import upload had no size cap

Jen's viewer tier is read-only everywhere else, but IPAM Lite's five
write routes — saving or deleting an entry, a range action, and both
steps of a CSV import — checked only subnet access, never the role.
The templates hid the buttons from viewers, so the UI looked
read-only while the routes underneath it were not. Every write route
now refuses a viewer up front, before it even looks at the subnet or
the submitted form, with a plain "Viewers can look at IPAM but not
change it."

Separately, a CSV import read the whole uploaded file into memory
before its 2,000-row cap ever applied, and Jen itself sets no upload
size limit. Uploads are now capped at 2 MB — about 40x the row cap at
a typical export's row width — checked both off the browser's
declared size and against the bytes actually read, so neither an
honest nor a lying upload gets past it. No functional change for a
legitimate import. Requires Jen 5.34.0 or later, unchanged.

## [1.5.1] - 2026-09-15

### Imports only `jen.plugin_api`

Jen 5.34.0 introduces one import surface for plugins, `jen.plugin_api`
— a versioned re-export of what plugins have needed so far, so a rename
inside Jen can never silently break a plugin again. IPAM Lite now
imports from it and nowhere else inside `jen`, and its manifest
declares `"plugin_api": 1`. No functional change. **Requires Jen
5.34.0 or later** (a 5.34.0 beta counts).

## [1.5.0] - 2026-09-13

### Uses everything Jen already knows about a subnet

IPAM Lite was born out of not wanting to populate Netbox when all the
information needed is already in Jen — but until now it only used two
pieces of it (Kea's leases and reservations) and treated everything
else in a subnet as "available". This release reads the rest, through
Jen v5.30.0's `subnet_context` (so **Jen 5.30.0 or later is required**):

- **Gateway, DNS servers, the Kea servers' and the Jen host's own
  addresses, network and broadcast** are a new **Infrastructure**
  status — labelled for what they are, counted as used, never offered
  as free. An unmanaged subnet can record its gateway when it's added
  (a new optional field) for the same effect.
- **DHCP pools** are shown under the subnet header and every address
  inside one carries a `pool` badge. That's what makes **✨ Next free**
  possible: one click finds the first available address *outside*
  every pool — the thing Netbox was being kept around for — and opens
  it for editing.
- **The devices table.** A lease's row now shows the device Jen has
  seen for that MAC (name, vendor, icon) in its own column, and the
  edit form prefills Owner from the device's owner.
- **Subnet notes** from Jen's Subnets page appear under the header.

### Conflicts are conflicts

A `static` or `planned` entry whose address now carries a dynamic
lease used to be shown as plain "Dynamic" — the lease silently won.
It's now a **Conflict** (its own red count, filter tab and status),
showing both the designation and the lease's hostname/MAC, with the
lease link beside it. The fix is either a reservation for the intended
device or a corrected entry; IPAM won't guess.

### Big subnets

- The overview no longer builds the full address space of every subnet
  just to count it (a /16 was 65,534 entries plus two queries per card
  on every load): counts come from set arithmetic over the lease,
  reservation and entry sets.
- The detail page collapses runs of four or more consecutive available
  addresses into one row (`10.0.0.20 – 10.0.0.199 · 180 available`),
  split at pool boundaries; click a run to expand it, or "show every
  address". Subnets up to a /22 still list everything.

### Range operations, history, and the rest

- **Range…** marks a from–to span Planned or Static with one label and
  owner, or clears it — up to 1024 addresses per action, never touching
  an address with a Kea lease or reservation, one history row each.
- **History is finally visible**: the last changes to an address in
  its edit modal, a "Recent changes" panel on the subnet page, and a
  history CSV. Migration 14 indexes the history table for it.
- Manual **hostname and MAC are allowed on Kea-subnet entries** too (the
  columns always existed; only unmanaged subnets could use them) — a
  genuinely static host has a MAC the operator knows, and Network
  Discovery v1.1.0 matches on it.
- `?ip=` on a subnet page opens that address for editing (Network
  Discovery's "Add IPAM entry" link uses it).
- **Netbox-shaped export** (`address, status, dns_name, description,
  tenant`) beside the Jen CSV, for anyone keeping both.
- Every CSV cell goes through Jen's formula-injection guard (a cell
  starting with `=`, `+`, `-`, `@` is quoted); a local copy of the rule
  applies on older Jens.

### Housekeeping

- `tools/test_plugin.py`: the plugin's own unit checks (space
  composition, counting, run collapsing, next-free, ranges, import
  parsing) run in CI after `verify.py`, with no Jen or database needed.
- Migrations 14 (history index) and 15 (`ipam_subnets.gateway`) are
  plain portable DDL like the rest.

## [1.4.6] - 2026-09-13

### Housekeeping: the IPv4-only note, back from the bundled copy

Jen v5.0's IPv6 rollout added a gated "IPAM Lite tracks IPv4 addresses
only" notice to the overview page (shown only when Jen's IPv6 support
is enabled) and an "IPv4 only" scope note to the README — but only in
the copy bundled inside `jen-kea`, never here; Jen's own test suite
checks for both, and caught the gap the moment the bundled copy was
resynced from this repo. Both are now here, so the two copies are
identical. No functional change.

## [1.4.5] - 2026-09-13

### Housekeeping: same lint rules as Jen

Jen bundles a byte-for-byte copy of this plugin under
`jen-kea/plugins/ipam/` and lints its whole tree in CI with its own,
stricter ruff configuration (`ruff check .` and `ruff format --check
.`). This repo's `ruff.toml` is now identical to Jen's, ruff is pinned
to the same version in CI, and `plugin.py` is reformatted to match —
so a resync into Jen can never fail Jen's lint. Mechanical only: import
ordering, formatting, and two unused loop variables renamed. No
functional change.

## [1.4.4] - 2026-09-13

### Fix: migrations were MariaDB-only — installs on MySQL 8 could never migrate

Every schema change since v1.3.0 used MariaDB's `ALTER TABLE … ADD
COLUMN IF NOT EXISTS` / `DROP INDEX IF EXISTS` / `ADD … KEY IF NOT
EXISTS` forms. MySQL 8 has no `IF [NOT] EXISTS` for those, so on a
Jen running against MySQL the first ALTER (migration 4) was a syntax
error, the migration run stopped there, and — since Jen v5.28.1 gates
activation on migrations — the plugin never enabled. Jen supports both
databases; this plugin only ever worked on one.

The migrations are now plain, portable DDL, and the manifest uses
Jen's explicit `{version, description, sql}` format instead of the
flat positional list, so each migration's number is pinned in the file
rather than implied by its position. Versions 1–13 map one-to-one onto
the old positions, so an existing install (which has all thirteen
recorded) runs nothing new; a fresh install runs all thirteen on
either database.

Idempotency moved from the SQL to Jen: **this release requires Jen
v5.28.2**, whose migration runner treats "duplicate column", "duplicate
key name" and "can't DROP — doesn't exist" as *already in the desired
state* and records the migration as applied rather than failing. That
is what lets migration 8 (`DROP INDEX ip`, which undoes v1.1.0's
`UNIQUE` on `ip`) run cleanly on a fresh database that never had that
index, without MariaDB's `IF EXISTS`. On an older Jen the manifest is
refused at install time with the usual "requires Jen …" message.

## [1.4.3] - 2026-09-13

### Housekeeping: dead `.enabled` marker, stale install docs

Dropped the in-tree `.enabled` file — Jen has kept its enable marker
outside the plugin directory (`/var/lib/jen/plugins-enabled/`) since
v5.13.0, so the one shipped in the zip did nothing. The README's manual
install steps still told you to `touch .enabled` in `/opt/jen/plugins`,
a path Jen no longer installs to; they now describe the Settings →
Plugins install (the registry-pinned, checksum-verified path) and the
actual manual location. Added a Development section covering
`tools/verify.py --build` and what CI enforces. No code changes.

## [1.4.2] - 2026-09-13

### Fix: unmanaged subnets ignored Jen's subnet restrictions

Every route gates a Kea-managed subnet through Jen's own subnet-access
check, so a user restricted to specific subnets only ever sees those.
Unmanaged subnets had no equivalent check at all — only "logged in" —
so a subnet-restricted viewer could open, export, annotate, and clear
entries on *any* unmanaged subnet, and the overview page listed them
all regardless. Unmanaged subnets aren't part of Jen's subnet map, so
there's no per-subnet grant to consult; the fix treats them like any
other out-of-scope subnet: a user whose access is restricted to
specific Kea subnets gets none of them, on the overview and on every
detail/edit/import/export route. Unrestricted users and superadmins
see no change.

Separately, the entry save/clear routes answered an access-denied
POST with a raw JSON `403` — but the forms that post to them are plain
HTML forms, so the browser just showed `{"error": "Access denied"}` as
a page. They now flash and redirect like every other error path.

### Fix: Content-Security-Policy compatibility (no inline scripts)

Jen v5.22.0 dropped `'unsafe-inline'` from its script-src CSP — every
`<script>` tag now needs a per-request nonce, and inline event-handler
attributes (`onclick=`, `oninput=`, `onmouseover=`, etc.) are simply
never executed under that policy. This plugin's two templates
(`index.html`, `subnet.html`) still had ~19 inline handlers and two
un-nonce'd `<script>` blocks from before that change, so every button,
filter tab, and the per-row edit action silently stopped working the
moment CSP enforcement was turned on — nothing errored, the browser
just refused to run the attribute.

Every inline handler is now bound via `addEventListener` (delegated on
the containers that already existed — `#filter-tabs`, `#ipam-table` —
for the per-row edit button and the filter tabs, so a new row or a new
tab doesn't need a new listener), both `<script>` blocks carry
`nonce="{{ csp_nonce }}"`, and the two `onmouseover`/`onmouseout`
handlers on the subnet-card hover effect became a plain CSS `:hover`
rule instead of JS entirely. No functional or visual change — every
button does exactly what it did before, just via a CSP-compliant
binding.

Also corrected `manifest.json`'s `changelog_url`, which pointed at the
copy of this file bundled inside the main `jen-kea` repo instead of
this repo's own — stale since this plugin was split out on its own.

## [1.4.1] - 2026-08-23

### Fix: version-bump-only release — v1.4.0 never actually shipped

v1.4.0's source was correct, but the repo's `plugin.zip` — the actual
artifact Jen's Update button downloads from `raw/main/plugin.zip` —
wasn't rebuilt alongside it, so the update silently kept installing the
old v1.3.3 code. No functional changes from what v1.4.0 was meant to
be; this release exists only to get a correctly-built `plugin.zip` onto
`main` under a version number that was never live. See v1.4.0 below for
the actual feature changes (import, Planned status, auto-detect
Static).

## [1.4.0] - 2026-08-23

### Feature: import from Netbox, Jen's own export, or other CSV sources

New "⬆ Import" button on each subnet's detail page. Upload a CSV and
pick a source:

- **Jen IPAM export** — round-trips Jen's own `Export CSV` output.
  Rows with `status=dynamic`/`reserved` are skipped on import (that's
  Kea-derived state, not a manual IPAM annotation); `static` and
  `planned` rows import as-is.
- **Netbox** — reads a Netbox "IP Addresses" export. Matches `address`
  (tolerates the `10.0.0.5/24` CIDR form Netbox uses), `status`,
  `dns_name`, `description`/`comments`, and `tenant`. Netbox's
  `reserved` status maps to Jen's new `planned` status (see below) —
  both mean "set aside, not actively assigned yet." `dhcp`/`slaac`
  rows are skipped since Kea already owns that state for managed
  subnets.
- **Generic CSV** — column-name sniffing for anything else (`ip`/
  `address`, `label`/`name`, `owner`/`tenant`, `notes`/`description`,
  `hostname`, `mac`, `status`), so exports from other tools can be
  imported without a Jen- or Netbox-specific format.

Nothing is saved on upload. Import is a two-step preview → confirm
flow: rows outside the target subnet's CIDR are filtered out and
counted, the parsed rows are shown in a table, and only "Confirm
Import" writes to `ipam_static_entries` (upserted the same way a
manual edit is — importing the same IP twice just updates it). Each
import writes a summary line to the audit log and one `import` row
per address to `ipam_assignment_history`. Capped at 2000 importable
rows per file.

### Feature: third "Planned" status, and auto-detecting Static on edit

The edit-address modal previously offered only Available and Static.
Two related changes:

- Typing into Label/Owner/Notes (or Hostname/MAC on unmanaged subnets)
  while an address is still set to Available now switches the Status
  dropdown to Static automatically, rather than silently leaving it as
  a plain annotation. Clearing those fields back to empty switches it
  back to Available. Manually picking a status yourself (including
  picking Available back again, or picking Planned) is respected for
  the rest of that modal session — the auto-switch only ever acts on
  an untouched Available dropdown.
- Added a third status, **Planned** — "earmarked for future use,"
  distinct from a Kea reservation (`reserved` status is Kea's own DHCP
  reservation and is unrelated). Shown throughout with a violet ◔/●
  marker: subnet summary card, filter tabs, table rows, edit modal,
  index-page subnet cards and legend, CSV export, and import preview.

DB: new `entry_status` column on `ipam_static_entries`
(`static`/`planned`/`available`), backfilled once from the existing
`is_static` flag. `is_static` is kept in sync going forward for
backward compatibility rather than dropped.

### Fix: reservation quick-link now shows for Planned addresses

The 📌 "Create Reservation" quick-link in the table's action column
previously only appeared for Available and Static rows; it now also
appears for Planned, since a planned address is exactly the kind of
row someone is likely to turn into a real reservation next.

## [1.3.3] - 2026-08-15

### Feature: multi-select status filtering on the subnet detail page

Requested directly: previously the status filter tabs (All / Available
/ Dynamic / Reserved / Static) were single-select — clicking one
deselected any other. Now Available/Dynamic/Reserved/Static toggle
independently and can be combined (e.g. show Reserved + Static
together, excluding Available/Dynamic), while "All" remains a distinct
action that clears back to showing everything rather than being one
more option to combine with the others. Deselecting the last active
filter falls back to "All" automatically rather than leaving a
confusing empty table with no obvious way back.

Pure client-side change — `_currentFilter` is now a `Set` instead of a
single string, with `toggleFilter(f)` replacing the old `setFilter(f)`
for the four specific status buttons and a new `setFilterAll()` for
the "All" button specifically. No backend or database changes.

**Verification:** the actual filter logic (not a reimplementation of
it) was extracted and run directly under Node.js against 13 scenarios
covering the exact requested behavior — toggling multiple filters on
together, toggling one back off while others remain active, the
empty-selection fallback to "All", and a three-way combination — all
passed. No headless browser was available to click-test the UI itself,
so this covers the actual selection/matching logic precisely rather
than the full rendered page.

## [1.3.2] - 2026-08-15

### Fixed: every POST form was missing its CSRF token — guaranteed 403 on save/delete/add-subnet

**Bug** — none of this plugin's four POST forms (`edit-form` /
save_entry, `clear-form` / delete_entry, `subnet-delete-form` /
delete_subnet, and the add-unmanaged-subnet form) included a
`csrf_token` hidden input. `csrf_token()` is registered as an
app-wide Jinja global by Jen's core `context_processor` and is
genuinely available inside plugin templates — it was just never
called in any of these four forms. Every submission through any of
them hit Jen's CSRF middleware and got rejected with a 403
"session security token is missing or expired," regardless of how
valid the actual session was.

**Fix** — `<input type="hidden" name="csrf_token" value="{{ csrf_token() }}">`
added to all four forms in `templates/ipam/subnet.html` and
`templates/ipam/index.html`.

**Verification** — reproduced against this plugin's own real code
running inside a real Jen instance: real login, real session, real
CSRF middleware enabled (the test suite it was found from normally
runs with CSRF checks off, which is exactly why this had no test
coverage). Confirmed all four forms genuinely 403 before the fix and
genuinely succeed after it, using a token actually extracted from the
real rendered page rather than a synthetic one — including this
plugin's own DB migrations and full `kind`-parameterized route set
(`/entry/<kind>/<subnet_id>`, `/subnets/add`, `/subnets/<id>/delete`),
not just the simpler bundled copy of this plugin that ships inside
jen-kea itself (which had the same bug, fixed separately there).

## [1.3.1] - 2026-08-03

### Fix: superadmin couldn't see or use unmanaged subnet controls

**Bug** — `_is_admin()` checked `role == "admin"` only. Jen's actual role system is three-tier (`superadmin` > `admin` > `viewer`, per `jen/services/access.py`), so a `superadmin` account — the top-level role most installs actually log in as — evaluated as *not* admin. This hid the **＋ Add Unmanaged Subnet** button entirely and would have blocked subnet delete as well, even though `admin` accounts worked fine.

**Fix** — `_is_admin()` now delegates to Jen's own `is_admin_or_above()` helper instead of re-deriving role logic in the plugin, so it can't drift out of sync with core again.

## [1.3.0] - 2026-08-03


### Unmanaged subnets + audit fixes

**Unmanaged subnet support** — IPAM Lite is no longer limited to Kea-managed subnets. Admins can add non-DHCP subnets (e.g. a backend network) from the overview page via **＋ Add Unmanaged Subnet** (name, CIDR, description). Unmanaged subnets:
- Appear on the overview alongside Kea subnets with an **unmanaged** badge
- Never query Kea — addresses are only Available or Static
- Support per-address **manual hostname and MAC** fields (since there's no DHCP to supply them), with MAC validation and normalisation
- Can be deleted (admin only) from the detail page, cascading their entries
- Reject CIDRs that overlap any Kea-managed or existing unmanaged subnet; hard cap at /16, warning above /22
- Are visible to all authenticated users; add/delete is admin-only

**Schema changes** (idempotent migrations):
- New `ipam_subnets` table
- `subnet_kind` discriminator on `ipam_static_entries` and `ipam_assignment_history`
- `hostname`, `mac`, `is_static` columns on `ipam_static_entries`
- The global `UNIQUE(ip)` is replaced with `UNIQUE(ip, subnet_kind, subnet_id)` — previously an entry saved in one subnet could silently overwrite the same IP string tracked in another subnet
- New index on `(subnet_kind, subnet_id)`

**Audit fixes:**
- Reservation identifiers are only rendered as MACs when `dhcp_identifier_type` is hw-address; other identifier types (client-id, DUID, circuit-id) display as labelled hex instead of garbage, and over-length identifiers are no longer silently truncated
- Reservations with NULL/zero `ipv4_address` (hostname-only / option-only) are excluded from the address-space query
- DB connections are now released in `finally` blocks — previously an exception mid-query stranded a pooled connection
- "Available with annotation" is now a real state: `is_static` is stored explicitly, so saving an annotated IP with status Available no longer forcibly displays it as Static (existing entries migrate as Static, preserving current behaviour)
- Saved IPs are validated as belonging to the subnet's CIDR
- All plugin-written timestamps now use `UTC_TIMESTAMP()` per Jen's UTC-throughout convention
- CSV export filename is sanitised (subnet names with spaces/quotes no longer malform the `Content-Disposition` header)
- The `filter` query parameter is whitelisted server-side
- Edit modal data is passed via `data-entry` JSON attributes instead of hand-escaped inline JS arguments
- The ✕ clear-search button described in the 1.2.0 changelog now actually exists
- Per-subnet summary errors on the overview are logged instead of silently swallowed
- Redundant class-swap logic in the filter-tab JS replaced with `classList.toggle`

## [1.2.1 – 1.2.3]

Changelog entries were not recorded at release time.

## [1.2.0] - 2026-06-09

### Search, MAC display, quick links

**Live search** — A search box above the address table filters as you type across IP address, hostname, label, MAC, owner, and notes simultaneously. No page reload — purely client-side filtering so it works instantly across all 500+ addresses in a /23. Combines with the status filter tabs: you can filter to "Reserved" and search within those results. A result count shows how many addresses match. An ✕ button clears the search.

**MAC address column** — MAC addresses for dynamic and reserved IPs are now always visible in the table rather than only appearing in the edit modal. Useful for cross-referencing with physical hardware.

**Quick action links** — second button per row based on IP status:
- Available / Static → 📌 "Create Reservation" — opens the Add Reservation form with the IP pre-filled
- Dynamic → 🔗 "View Lease" — links to Leases page filtered to that IP
- Reserved → 🔗 "View Reservation" — links to Reservations page filtered to that IP

**Filter tabs are now client-side** — the status filter tabs no longer reload the page; they use the same JS filtering as search. Switching between All/Available/Dynamic/Reserved/Static is instant.

## [1.1.0] - 2026-06-09

### Edit modal UX overhaul

- **Single ✏️ button** per row replaces the scattered "+ Note" / "Edit" / "✕" buttons
- **Context-aware modal** — fields shown depend on the IP's current status:
  - Dynamic / Reserved: Notes field only (label/owner/status are read-only from Kea). Kea hostname and MAC shown as read-only info.
  - Available / Static: Status selector (Available ↔ Static), Label, Owner, Notes all editable
- **Status selector** for available/static IPs — mark an address as Static to designate it as intentionally assigned outside the DHCP pool (router, NAS, printer, etc.)
- **"Clear all notes"** button in the modal removes the IPAM entry entirely
- Setting status back to Available with no other fields also clears the entry cleanly

## [1.0.0] - 2026-06-08

### First full release

- **Overview page** — all accessible subnets shown as cards with stacked utilisation bars (dynamic/reserved/static/available) and percentage used
- **Subnet detail page** — full address space table showing every IP in the pool with its current status
- **Status types:** Available (no lease/reservation/note), Dynamic (active DHCP lease), Reserved (Kea reservation), Static (manually noted)
- **Notes/annotations** — click "＋ Note" on any IP to add a label (e.g. "NAS"), owner (e.g. "Matthew"), and free-text notes. Edit or remove at any time.
- **Filter tabs** — filter the address table by status (All / Available / Dynamic / Reserved / Static)
- **CSV export** — download the full address space as CSV for any subnet
- **Assignment history** — every add/edit/remove is logged to `ipam_assignment_history` with user and timestamp
- **Subnet access control** — respects Jen's role-based subnet restrictions

## [0.1.0] - 2026-06-05

- Stub plugin for framework testing

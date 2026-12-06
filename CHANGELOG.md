# Changelog

*Detailed per-series notes for the 3.x line live in [docs/release-history/](docs/release-history/).*

## [7.3.0-beta.8] - 2026-12-06

**The eighth beta of 7.3.0: the five findings of an outside review of 7.3.0-beta.7. What a plugin is told about Kea's reservations is all of them or an error, never a part; DNS sync and Presence never follow a redirect with a credential; DNS sync stops on an IPAM source or a saved subnet selection it could not read; and Presence asks once for all the clients it follows. With them, corrections of the notes of 7.3.0-beta.7. This is a beta: it is offered to installs on the beta channel only.**

**What an operator does or notices.**

1. **Update DNS sync and Presence if you installed them from the registry** (dns-sync 1.2.1, presence 1.3.1). The copies that ship inside Jen are these releases already. The five remaining bundled plugins are unchanged.
2. **A DNS server or a Presence endpoint that answers with a redirect is now a failure.** DNS sync says "The DNS server answered with a redirect (HTTP 302). Jen does not follow a redirect: check the server's address." and Presence says the same of "the endpoint" and "the sink's address". If the address you saved is `http://` and the server sends every request on to `https://`, save the `https://` address. Before, the request was sent again to wherever the answer pointed, with its sign-in.
3. **On an install that keeps reservations in Kea's MySQL database AND in Kea's configuration file, a plugin's list of reservations fails while Kea does not answer.** In 7.3.0-beta.7 it showed the database's reservations alone, and DNS sync then removed the DNS records of the file's reservations. Now DNS sync stops that sync and changes nothing; IPAM, Network discovery, Watchdog and Wake-on-LAN show what they show for a read that failed. The same holds after a restart of Jen until Kea has answered once. An install whose configuration file holds no reservation is not affected: Kea's database is the whole answer there, with Kea stopped too.
4. **DNS sync stops a sync whose IPAM entries could not be read.** A database error on IPAM Lite's table was taken for "IPAM has no entries", and the sync removed every record that came from IPAM. The server's row now says "Jen could not read Kea's leases or reservations or IPAM's entries, so nothing was changed; the details are in Jen's log." IPAM Lite not being installed is still "no entries".
5. **DNS sync stops a sync whose saved subnet selection is damaged.** "This server's saved subnet selection could not be read. Open the server, choose its subnets again and save." The settings form cannot save such a value; a row changed by hand or by a restore could hold one, and it was read as "no subnets", which removes every record.
6. **Presence follows hundreds of clients at the cost of one read.** 7.3.0-beta.7 asked once for each followed client, each a scan of Kea's lease table. See "One read for several clients" below for the measured times.
7. **Presence marks nobody away while Kea's leases cannot be read.** A lease-expired event that arrived while the lease store was unreadable marked the client away.

### A redirect is never followed with a credential (the review's finding 1)

DNS sync's requests to AdGuard Home carry `Authorization: Basic`, its requests to Pi-hole a session id, and Presence's HTTP sinks an optional `Authorization: Bearer`. All went through `urllib.request.urlopen`, which follows a redirect and sends the request's headers to the new address. A DNS server or endpoint that answered 301, 302, 303, 307 or 308 was therefore sent the credential's request at an address the operator never entered. Each plugin now opens every request with an opener of its own whose redirect handler refuses (`_NoRedirect`, `_open_no_redirect`); nothing process-wide is installed. A 3xx answer is a failed call with the sentence of item 2, and the `Location` value is put in no message and no log line. No bundled `plugin.py` calls `urlopen` any more, and each plugin's own tests hold that.

This is older than 7.3.0: dns-sync 1.0.0 to 1.2.0 and presence 1.0.0 to 1.3.0 behave so, on 7.2.2 as well. It needs the configured server itself, or something on the path to it over plain `http://`, to answer with the redirect. During a sync whose every write is redirected, DNS sync still tries each record once and each is refused at the redirect; no credential leaves for the second address and the ledger records only what succeeded.

Jen's own outbound requests were read for the same fault and none changed. Alert deliveries are sent with redirects off (`alerts.py`). The restore tool refuses them (`jen/tools/restore.py`). The helper-signature fetch, the plugin registry and a plugin's download carry no credential. Jen's requests to Kea itself (`jen/services/kea.py`) do follow a redirect; that is registered below.

### Every reservation, or an error (the review's finding 2, new in 7.3.0-beta.7)

`plugin_api.reservations4()` promised every IPv4 reservation Kea has. On an install that reads reservations from Kea's MySQL tables it reads the configuration file's reservations beside them, by asking Kea. When Kea did not answer, the store fell back to the table's own statements, which is right for a page (the Reservations list says "Kea did not answer, so reservations in its configuration file are not shown") and wrong for a caller that is told "these are all". `reservations4()` now calls the store's `refuse_if_file_may_hold()` before the read and after it: `StoreUnavailable` when the file's reservations cannot be read and this process last saw one or more in the file, or has not read the file yet. The second call catches a Kea that stopped answering between the check and the read. Where the file was last read with none in it, nothing changes.

The fallback was read while 7.3.0-beta.7 was built and judged safe, and the executing pass on that release did not find it; an outside review did. No release before 7.3.0-beta.7 has `reservations4()`.

### DNS sync: a source or a scope that could not be read stops the sync (findings 3 and 4)

`_ipam_for_subnets` caught every exception and answered an empty list, so that an install without IPAM Lite works. It now answers empty only for the database's "table does not exist" (error 1146); any other failure raises the plugin's `_SourceFailed`, which `_plan_for_target` already turns into a plan of nothing and the sentence a sync stops on. It is also no longer read for a server whose sources do not include IPAM. This fault is older than 7.3.0 (the pass on 7.3.0-beta.7 registered it as BT1).

`_desired_for_target` reads the saved subnet selection with the new `_target_subnets_strict`: a JSON list of whole numbers (an empty list is valid and means no subnet), or `_ScopeInvalid`. Anything else, a NULL included, plans nothing and gives the sentence of item 5. The pages that only show a server keep the tolerant reader. An empty selection saved by the operator still removes the server's records, as it did: that is what deselecting every subnet asks for.

### One read for several clients (finding 5)

`jen.plugin_api` has one new name, `leases4_of_macs(macs)`: the current IPv4 leases of several hardware addresses from one read of the store, as `{mac_hex: [lease, ...]}`, each list the newest first, an address with no current lease absent. On Kea's MySQL tables it is one statement for every 500 addresses (`sql_engine.active_leases_of_macs`); where the leases are read from Kea it is one pass over the leases Kea gave (`api_engine.active_leases_of_macs`). It raises as the four reads of 7.3.0-beta.7 do. `PLUGIN_API_VERSION` stays 3.

Presence 1.3.1 uses it for the addresses of the clients it follows, behind every render of its list and every neighbor pass. Measured on the test machine (MariaDB, 10,000 current leases, 1,000 followed clients of which 100 hold a lease): one `leases4_of_macs` took 0.012 s; the 1,000 reads of `leases4_of_mac` that Presence 1.3.0 made took 2.86 s. The executing pass on 7.3.0-beta.7 measured 62.7 s for that case on its own machine, against 0.16 s for the one statement of 7.3.0-beta.6. Where the leases are read from Kea it was not timed; the unit test holds that it is one read of the leases and no command for each client.

Presence's `_has_active_lease` answered "no lease" for a lease store that could not be read; it answers "yes" now, which at its one caller means "leave the recorded state as it is" (BT2 of the pass on 7.3.0-beta.7).

### A plugin release on an earlier beta of 7.3.0

Any beta of 7.3.0 satisfies `requires_jen: 7.3.0`, so a plugin release can be installed on a beta that lacks a name it imports. Presence 1.3.1 on 7.3.0-beta.7 finds no `leases4_of_macs` and reads once for each client, as 1.3.0 did. DNS sync 1.2.1 imports nothing new. On 7.3.0-beta.1 to beta.6 both fail each read with a logged import error, as their 7.3.0-beta.7 releases do. Update Jen first. A check of a plugin's needed names when it is loaded was considered and is not in this beta. No stable release is affected.

### A manifest can say it reads nothing of Kea's

`"kea_stores": []` in a plugin's manifest says "this plugin reads no lease and no reservation". It gets no chip and Health does not name it, on every install. A manifest without the key is still read as `["sql"]` (BT13).

### Corrections of the notes of 7.3.0-beta.7

- **Item 6 and the section "The keys Kea writes into a reservation's options" named an effect the product did not have.** Jen did not read a configuration file as changed by hand because a reservation carried an option: both places that decide whether the file is the daemon's configuration compare without the recorded defaults. The five recorded paths change one thing only, the wording of the sentence that names a difference, and they turned the weekly compatibility test green. The recorded `code` is the value 6, so a reservation option with a code that is not 6 is still named in that sentence. (BT4)
- **Item 3 named one effect of file reservations reaching the plugins on the usual install.** There are more: where a client is reserved in both Kea's database and its configuration file, DNS sync replaces the database row's record with the file's hostname, since the file's is the reservation Kea uses; and reservations in the file, global ones included, also reach Network discovery, Watchdog and Wake-on-LAN. (BT12)
- **`leases4_of_mac` does not take "any spelling" of a MAC.** It takes hex with `:` or `-` between the bytes, or with nothing between them, in either case of letters. Dotted groups, a leading space or `0x` answer an empty list. The docstring and `plugins/README.md` say so now. (BT15)
- **The cost of Presence's lookup was understated**: it was a scan of the lease table for each client, not "a handful" of reads. (BT3)

### The definition changed, and its uses

"What `reservations4()` answers" changed from "what could be read" to "every reservation or an error". Its uses are the five bundled plugins that call it (DNS sync, IPAM, Network discovery, Watchdog, Wake-on-LAN), each of which already catches a failed read; no caller in Jen's core. Safety invariant KEASTORE-024.

The six layers. Live: a plugin's page and job get the whole set or the error (`tests/test_q272.py::TestEveryReservationOrARaise`, `tests/test_q272_plugins.py`). Persisted: DNS sync's ledger is not written by a sync that stopped (`tests/test_q272_plugins.py`). Derived: nothing is stored from the read. Delivered: the two releases, the registry's version, URL and checksum for each, and the bundled copies equal to them (`tests/test_plugin_registry.py`). Restored and exported: nothing of this is in a backup, a recovery bundle or an export.

### Words a script may match

- **DNS sync:** "The DNS server answered with a redirect (HTTP <code>). Jen does not follow a redirect: check the server's address."; "This server's saved subnet selection could not be read. Open the server, choose its subnets again and save."; the sentence of 7.3.0-beta.7 is now "Jen could not read Kea's leases or reservations or IPAM's entries, so nothing was changed; the details are in Jen's log."
- **Presence:** "The endpoint answered with a redirect (HTTP <code>). Jen does not follow a redirect: check the sink's address."
- **Plugin API:** `leases4_of_macs`. **Manifest:** `"kea_stores": []`.

### Registered, not fixed here

- **The plugin queue still waits** (SP-1 to SP-6, DS-2 to DS-6, PR-2 to PR-5, WOL-5 to WOL-21 and the P3 rows of the plugin audit on 7.2.0). SP-1 and SP-2 are P1 rows of that audit, older than 7.3.0.
- **Of the pass on 7.3.0-beta.7:** BT5 (keys Kea adds that the recorded defaults still miss), BT6 to BT10, BT18 and BT19 (7.3.0-beta.6's rows: a daemon that dies later than three seconds after a restart, the legacy path, a hung status, a restore with two faults), BT14's wording, BT26 (the support bundle's `plugins.json` carries neither `kea_stores` nor `store_ok`), the nits BT20 to BT27.
- **Jen's own requests to Kea follow a redirect.** `kea.py` posts each command with the `requests` library's defaults. By that library's documented behavior the sign-in header is dropped when a redirect leads to a different host or port, and a 307 or 308 sends the command's body again to the new address. This was read, not run, and is not changed in this beta: the Kea server is the machine Jen manages, and an install whose Kea address answers with a 307 or 308 works today and would stop working.
- **A check of a plugin's needed names at load time** (the review's compatibility concern), as said above.
- **The helper.** No helper build is in this beta and none is needed for it. Three things only a build would close are unchanged: `reset-failed` for a start limit used up by starts Jen did not send, the control-socket password file on the Kea host, and a host-side check after a restart.

### Verified

Before filing, on the test machine (Ubuntu 24.04, Python 3.12, MariaDB). The whole unit suite: `10 failed, 22630 passed, 198 skipped`. Eight of the ten are that machine's own and fail on every tree there (it is no CI runner: `test_install_database` 2, `test_jen_update_root` 4, `test_kea_helper_investigation` 1, `test_no_shipped_symlinks` 1). Two were this release's: a count of the store's lease reads that the new read moved, and a British spelling in a new test; both were corrected, and fourteen files around them ran again on the last tree, `906 passed, 1 skipped`. The new tests: 28 in `tests/test_q272.py` and 63 in `tests/test_q272_plugins.py`, the second against real local HTTP and HTTPS servers and the real database driver. With the plugin files and the plugin reads of 7.3.0-beta.7 put back, 49 of those 63 failed: every test of a redirect, of a sync while Kea does not answer, of a failed IPAM read, of a damaged saved selection and of the one lease read. bandit: no new finding. The e2e job's three steps: `649 passed, 9 skipped`, `16 passed, 1 skipped`, `1 passed`. Each plugin's own harness: `all plugin checks passed` (dns-sync 262 checks, presence 372), and each plugin's old `plugin.py` under its new harness failed (26 and 25 checks, then a missing name). The bundled copies equal the plugin branches and the registry pins their zips.

**Not run:** a real Kea under any of this (the unit tests answer for Kea with the recorded worlds of `tests/test_q268_b.py` and `tests/test_q269_n.py`; the compatibility and system workflows run real daemons after the tag, and no scenario of theirs calls a plugin); a real AdGuard Home or Pi-hole (the tests' DNS server is a local stand-in that speaks the endpoints the plugin calls); the whole suite on MySQL 8 and under Python 3.10 (CI's legs do; the plugins' own harnesses ran under Python 3.10); the bulk read's timing where leases are read from Kea; a plugin's page in a browser; both model walks at 500 seeds (no investigation code changed).

## [7.3.0-beta.7] - 2026-12-05

**The seventh beta of 7.3.0: the plugins read Kea's leases and reservations through Jen. Six of the seven bundled plugins read Kea's MySQL tables with their own statements, so on an install whose Kea keeps its leases in a lease file, or its reservations in its configuration file or a database Jen has no account on, they showed nothing or failed. A plugin now asks Jen, which answers the same on every store, and a plugin that still reads the tables itself is marked on the Plugins page and named by Health. With it, one debt of 7.3.0-beta.6: the record of the keys Kea writes into a reservation's options. This is a beta: it is offered to installs on the beta channel only.**

**What an operator does or notices.**

1. **Update the bundled plugins you use.** All seven have a new release (dns-sync 1.2.0, ipam 1.9.0, network-discovery 1.4.0, presence 1.3.0, switchport 1.1.7, watchdog 1.2.0, wol 1.3.0). The copies that ship inside Jen are these releases already. A copy you installed from the registry is updated on Settings, Plugins as before.
2. **On an install that reads Kea's leases or reservations from Kea itself, the six plugins work.** IPAM's map shows leases and reservations, Network discovery knows which addresses are reserved, Watchdog and Wake-on-LAN list reserved devices, DNS sync sends leases and reservations, Presence resolves a client's address. Before, these read tables that were empty or not reachable.
3. **On an install whose Kea keeps everything in its MySQL database, the plugins also see a reservation kept in Kea's configuration file.** They did not before. Nothing else changes there.
4. **A plugin that reads Kea's MySQL tables itself gets a chip, "reads Kea's MySQL tables",** on the Plugins page, on an install where Jen reads a half of Kea's data from Kea. Health has a new row, "Plugins read Kea's data through Jen", which warns and names the enabled plugins that do so. The plugin is still loaded. On an install that reads both halves from Kea's database the row is `skip` and no chip is shown.
5. **No plugin acts on a read that failed, and DNS sync is corrected (1.2.0).** Jen's read raises; it never answers an empty list. DNS sync took a source it could not read for an empty one, and a sync removes its own records that are no longer wanted: one failed read could remove every record it had put on the DNS server. A failed read now stops that sync, and the server's row and Preview say "Jen could not read Kea's leases or reservations, so nothing was changed". Presence, IPAM and Network discovery already refused to decide from a failed lookup. The pickers of Watchdog and Wake-on-LAN show no reservations and log a warning.
6. **A reservation in Kea's configuration file that carries an option no longer makes Jen read the file as changed by hand.** See "The keys Kea writes into a reservation's options" below.

### Four reads for a plugin (R41)

`jen.plugin_api` has four new names. `leases4()` is every current IPv4 lease. `leases4_of_subnet(subnet_id)` is those of one subnet. `leases4_of_mac(mac)` is those of one client, the one that ends last first; it takes the MAC in any spelling. `reservations4()` is every IPv4 reservation Kea would use. A lease is a dict with exactly `ip`, `hostname` (empty when none), `mac_hex` (twelve capital hex digits, empty when none) and `subnet_id`. A reservation is a dict with exactly `ip` (empty when it reserves none), `hostname`, `ident_hex` (capital hex), `ident_type` (Kea's number: 0 is a hardware address, 3 a client id) and `subnet_id` (`None` for a global reservation).

They add no new way into Kea's data. Each calls the door Jen's own pages use (`jen/services/kea_store/`), with the scope `ALL`: a plugin runs in jobs with no signed-in account, and applies the subnet rules itself to what it shows, as it did to its own statements. "Current" is the door's one definition (`leases_sql.ACTIVE_LEASE4` and its twin for a lease Kea itself answered). A store that cannot be read raises `StoreUnavailable`, or the error of the database; the functions catch nothing. `PLUGIN_API_VERSION` stays 3: adding a name does not move it. `get_kea_db`, `kea_db`, `kea6_db` and `ACTIVE_LEASE4` stay exported for a plugin written before this release, and reach Kea's MySQL tables only.

The module is `jen/services/plugin_store.py`. It is not part of the door and names no table of Kea's.

### Seven plugin releases (R42)

Twelve statements in six plugins named `lease4` or `hosts`: Presence four, DNS sync two, IPAM two, Network discovery two, Watchdog one, Wake-on-LAN one. Each is now one of the four reads, and what the statement filtered in SQL the plugin filters in Python: a hardware-address reservation is `ident_type == 0`, a reservation with an address is a non-empty `ip`. No bundled `plugin.py` names `lease4`, `hosts`, `get_kea_db`, `kea_db` or `ACTIVE_LEASE4` any more, and a test holds that for every plugin directory. The three reviewed lists in `tests/test_kea_store.py` that excused the plugins lost their plugin entries, but for two files whose text says "hosts" about something that is not Kea's table (Pi-hole's own path, a scan's own result key).

The six that read are MINOR releases and need Jen 7.3.0 (`requires_jen`), since they import names an earlier Jen does not have. Switchport reads nothing of Kea's: its release is 1.1.7, it adds the manifest key only, and it still runs on Jen 5.68.0. Each plugin's own harness passed, and each was run with the old `plugin.py` under the new tests, which failed.

Two things are different on purpose and one is a cost. DNS sync stops a sync whose leases or reservations could not be read (`_SourceFailed`, caught in `_plan_for_target`, which plans nothing and gives the sentence the sync stops on), and no longer reads a source the server is not set to use; the fault is older than this release (a Kea database that was away did the same), and reading through Jen makes a failed read more likely, since Kea itself must answer. On a MySQL install the reads include reservations of Kea's configuration file. And Presence's lookup of several clients' addresses is one read per client where it was one statement for all of them: it asks for the clients it tracks, a handful, each cycle.

**A plugin release installed on a 7.3.0 beta before this one** passes the version check, since any beta of 7.3.0 satisfies `requires_jen: 7.3.0`, and then fails each read with a logged import error. Update Jen first on such a box. No stable release is affected: 7.2.2 is refused the update by the version check.

### A plugin says which stores it reads (R43)

A manifest may carry `"kea_stores": ["sql", "api"]`. `"sql"` is "I read Kea's MySQL tables with my own statements", `"api"` is "I read through Jen". A manifest without the key is a plugin written before this release, and is read as `["sql"]`. `plugins.kea_store_ok(manifest)` is false only when this install reads a half of Kea's data from Kea itself (`kea_store.engine()`) and the manifest does not name `"api"`. `discover_plugins` puts the answer on each plugin as `store_ok`; the Plugins page shows the chip from it and `health._plugin_stores` the row. It is a chip and a warning, never a refusal to load: a plugin's pages that do not read Kea's data work as they did, and a refusal would take away a third-party plugin on the day an operator moves Kea's leases to a file.

### The keys Kea writes into a reservation's options (a debt of 7.3.0-beta.6, BS46)

When Jen asks whether Kea's configuration file is the configuration the daemon runs, it ignores the keys Kea adds by itself. Those are recorded per Kea version in `jen/data/kea_defaults_<major.minor>.json`, from real daemons. The recorder of 7.3.0-beta.6 paired reservations by identifier and so reached five keys the earlier one never compared: in every option of a reservation Kea writes `always-send`, `code`, `csv-format`, `never-send` and `space`. The recorded files did not name them, and the weekly compatibility run was red on that one test on every leg since. The effect in the product: a configuration file with a reservation that carries an option (a per-host DNS server, a boot file option) was read as not the daemon's configuration, so Jen treated the file as edited by hand.

The three files now carry the five paths (158 to 163 each), written from what compatibility run 47543580005 recorded on kea-dhcp4 3.0.5, 3.2.1 and 3.3.3, the MySQL and the PostgreSQL leg alike. Nothing else in them changed. A test holds the five for each version, and that a key Kea does not add (a `user-context`) is still a difference.

### The definition changed, and its uses

"How a plugin reads Kea's leases and reservations" is now a definition: the four names of `jen.plugin_api`. Its uses are the twelve places in six plugins, all moved; the count of statements naming `lease4` or `hosts` under `plugins/` is zero, held over every plugin directory by `tests/test_q271.py::TestTheBundledPlugins` and by the whole-tree guards of `tests/test_kea_store.py`, whose reviewed lists no longer excuse a plugin's statement. Safety invariant KEASTORE-023.

The six layers. Live: a plugin's page and its job read through the door (`TestTheFourReadsOnMySQL`, `TestTheFourReadsFromKea`). Persisted: a plugin's own tables are unchanged, and no migration is added. Derived: `store_ok`, the chip and the Health row are computed from the manifest and `kea_store.engine()` on every read and stored nowhere (`TestTheManifestKey`, `TestTheChipAndHealth`). Delivered: the seven releases, the registry's version, URL and checksum for each, and the bundled copies equal to them (`TestTheBundledPlugins`, `tests/test_plugin_registry.py`). Restored and exported: nothing of this is in a backup, a recovery bundle or an export; a plugin's manifest is part of the plugin, not of Jen's data.

### Words a script may match

- **Plugins page:** the chip "reads Kea's MySQL tables".
- **DNS sync:** a server's last result and Preview can read "Jen could not read Kea's leases or reservations, so nothing was changed; the details are in Jen's log."
- **Health:** a new check, id `plugin_stores`, title "Plugins read Kea's data through Jen", in the group "Jen". `/health-center/data` carries one more row.
- **Manifest:** the key `kea_stores`.
- **Plugin API:** `leases4`, `leases4_of_subnet`, `leases4_of_mac`, `reservations4`.

### Registered, not fixed here

- **The plugin queue waits.** The rows of the plugin audit on 7.2.0 that were planned beside this work are not in this beta: SP-1 to SP-6 (Switchport), DS-2 to DS-6 (DNS sync), PR-2 to PR-5 (Presence), WOL-5 to WOL-21 (Wake-on-LAN) and the P3 rows. SP-1 and SP-2 are P1 rows of that audit. They are older than 7.3.0 and are in 7.2.2 as they are here; this beta does not make them worse.
- **A third-party plugin that reads Kea's tables** keeps doing so, with the chip. Jen cannot move its statements.
- **IPv6.** The four reads are IPv4, as every bundled plugin is.
- **7.3.0-beta.6 had no executing pass**, by the maintainer's decision; the pass on this beta covers both. What that beta's notes registered stands as written there: the cost of the reservations list where reservations are in both places, the starter configuration on Kea 3.2 and later, a start limit used up by starts Jen did not send, a Kea host on the legacy path having no hold check, and BS6 to BS60 as listed.

**Verified.** Before filing, on the test machine (Ubuntu 24.04, Python 3.12, MariaDB). The whole unit suite, `10 failed, 22530 passed, 197 skipped`: eight are that machine's own and fail on every tree there (it is no CI runner: `test_install_database` 2, `test_jen_update_root` 4, `test_kea_helper_investigation` 1, `test_no_shipped_symlinks` 1), and two were reviewed lists that still named the plugins' statements (`tests/test_q250_b.py`, 60 queries of the `hosts` table to 55; `tests/test_q266_store.py`, the new module's two callers), brought to the new state and run again. That run was on the tree before DNS sync's correction; on the last tree the fifteen files that touch what changed after it ran again, `1049 passed`. bandit: no new finding. The e2e job's three steps: `649 passed, 9 skipped`, `16 passed, 1 skipped`, `1 passed`. Under Python 3.10.12 (an Ubuntu 22.04 container): eight files, `1127 passed`. Each plugin's own harness: `all plugin checks passed` (dns-sync 191 checks, ipam 361, network-discovery 212, presence 336, switchport 191, watchdog 167, wol 223), and each plugin's old `plugin.py` under its new harness failed. The bundled copies equal the plugin branches and the registry pins their zips (`check_bundle.py`). The defaults data: `kea_api_config.file_in_daemon` on a file whose reservation carries an option answered False with the old file and True with the new. **Not run:** the four reads against a real Kea (the unit tests answer for Kea with the recorded world of `tests/test_q268_b.py`; the compatibility and system workflows run real daemons after the tag, and no scenario of theirs calls a plugin); a plugin's page in a browser on an install that reads from Kea; the whole suite on MySQL 8 and on the last tree; both model walks at 500 seeds (no investigation code changed); the compatibility run on this tree, so `test_12` green is expected, not seen.

## [7.3.0-beta.6] - 2026-12-05

**The sixth beta of 7.3.0: a restart Kea did not survive is a failed change that is rolled back, an Edit of a database reservation is one command that deletes nothing first, the restore of a Kea API export acts on the hosts database only, and a device first seen while Jen could not read the reservations is announced when it can. With it, the rows of the pass on 7.3.0-beta.5 (BS1 to BS60) that sit in this code, and four findings of an outside review.** One step (Q270). No migration, no helper build, no sudoers line. Fixes only: the plugins are the beta after this.

**What an operator does or notices.**

1. **A restart Kea did not survive is a failed change (BS1).** After every restart Jen asks the unit's state again, three times in three seconds, and a unit that is not active is a failed restart: every server is put back on the configuration it had and restarted on it. **Every restart in File mode now takes about three seconds longer**; that is what the answer costs. A Kea host with no helper (the legacy path) is not checked. See "A restart is a success only when Kea stays running" below.
2. **A Jen that has just started waits before its first restart (BS17), and a wait outside a change says so (BS18).** A restart in the first eleven seconds of a Jen process waits for that window to pass. Restart Kea, a Config history restore, the Windows import and a certificate rotation show the same "waited N s" line a change shows.
3. **An Edit of a reservation kept in Kea's hosts database is one command (BS2, BS3).** It no longer deletes the reservation and adds it again. If Kea holds two reservations at one address in that subnet, the Edit is refused before anything is sent and says which to remove. If Kea does not answer in time, the page says the change may still be applied.
4. **The restore of a `kea-api` file acts on the hosts database only (finding 1 of an outside review, BS25, BS26).** A client that is also reserved in Kea's configuration file is no longer taken for the database's row. A reservation Kea stopped answering for is counted as "not known".
5. **A second client at one address can be added to the configuration file where Kea allows it (finding 2 of the outside review).** Where Kea's `ip-reservations-unique` is `false`. The Configuration Doctor and Health no longer fail "Same address reserved twice" there (BS20).
6. **A hung Kea server costs one wait, not ten (BS4).** A bulk release of 50 against a primary that accepted the connection and never answered took 904 seconds; the same hang is now one probe round.
7. **An unreadable cycle never acts as "none" (BS8, BS21, BS22, BS7).** A device first seen in an alert cycle that could not read the reservations is announced by the first cycle that can, once; the lease-history snapshot and the Problems sweep skip what they cannot judge; the REST timeline and the client page's DNS tab say the reservations could not be read.
8. **The starter `kea-dhcp4.conf` lists Kea's MySQL backend (BS5)**, so the configuration the page tests is one that starts on 3.0.5. The page says a passed test does not start Kea.
9. **Identifiers Kea re-spells are compared as Kea reads them (BS9)**, so a hand-written `1:2:3:4:5:6` is the same reservation as the `01:02:03:04:05:06` Kea runs.
10. **Words a script may match changed.** They are listed under "Words a script may match" below.

### A restart is a success only when Kea stays running (BS1, BS17, BS18)

The pass on 7.3.0-beta.5 closed BR1 on real systemd and found the half of it that pacing cannot reach. `systemctl restart` exits 0 when the unit was started. A configuration that `kea-dhcp4 -t` accepts can still be one the daemon refuses a moment later: an HTTP control socket on an address the host does not have, a MySQL lease database with no backend hook (BS5's file). systemd then starts the unit again until its start limit and leaves it `failed`. Jen said "Kea restarted", the change set kept the change, and there was no rollback. The same happens on 7.3.0-beta.4.

No helper build was needed. After a restart that answered `ok`, `kea_host.service_action` asks the same server's `status` (the helper's existing `service` op) at 1, 2 and 3 seconds after the restart returned, and the restart is `ok` only when all three say `active`. A state that is not `active` ends the checks and the answer is "<unit> did not stay running after the restart (systemd says: <state>)", which the change set treats as any failed restart. A restart that did not hold has used systemd's start limit by itself, so the pacing record of that server and daemon is filled and the rollback's restart waits about eleven seconds and starts the old configuration (reader K of the pass saw exactly that recovery by hand). A check that could not be asked, because SSH or the helper did not answer, leaves the restart `ok` and the change adds one warning, "Jen could not ask whether Kea stayed running after the restart". A Kea host still on the legacy path (no helper installed) gets no check and behaves as in 7.3.0-beta.5: the legacy grant has no status command, and a refused status read as "not active" would roll back every good change there.

The cost is about three seconds on every restart in File mode, held by the unit suite's clock and not by a sleep. A Jen restarted between saves forgot its count (BS17): a sixth start was sent and the unit ended `failed`. Jen keeps no count across its own restarts, so an empty record is now read as holding four starts made when the process began; a restart in the first eleven seconds of a Jen process waits, and one after it does not. Outside the change set a paced restart waited silently (BS18: Restart Kea five times took 9.9 seconds and said nothing); `kea_host.waited_sentence` is the one wording, shown by the change set and by every route that restarts a daemon by itself (six places). What this does not cover: a start Jen did not send can use the limit up and Jen cannot see it, and a unit that is already `failed` needs `systemctl reset-failed`, which only a helper build could do from Jen.

### Reservations are read, changed, checked and put back in one store (finding 1 of the outside review, BS2, BS3, BS11, BS23, BS24, BS25, BS26)

Kea's host commands act on two stores: its configuration file and its hosts database. The pass of the last beta and the review measured what they answer (kea-dhcp4 3.0.5, 3.2.1 and 3.3.4 with MySQL, and PostgreSQL on 3.0.5 and 3.2.1, 216 cells, the same on all of them; `docs/ARCHITECTURE.md` section 3.19). `reservation-get` with no target answers the file's copy for a client that is in both. With `"operation-target": "database"` it answers the database's, and result 3 for a client that is only in the file. `reservation-del`, `-add` and `-update` accept the target. `reservation-update` replaces the whole reservation, and when its add half is refused (two database rows at one address, the switch `true` or absent) the row it was asked to change is gone: Kea's own defect. `reservation-get-page` takes no notice of any target.

So every host command Jen sends now names `database` (`host_writes`, the one sender), and none names `memory`. The restore of a `kea-api` file read the file's copy of a client that was in both, replaced the database row with it when an add was refused, said "put back", and never restored a database row that had a file twin. It now reads, deletes, adds and puts back in the database, removes what `reservation-add` refuses from the put-back as from the add, goes on when its delete answers "not found", and says an outcome it cannot know: a lost reply at any of the four commands is "Kea did not answer, so Jen cannot tell whether this reservation was written. Restore the file again: a reservation that is already there is skipped.", counted as "not known" in the summary. The audit entry of a restore carries its own counts (added, skipped, failed, unknown) where it counted result lines ("12 parts failed" for 70 reservations).

The Edit of a database reservation sent `reservation-del` and then `reservation-add`. A Kea that answered the delete after Jen's ten seconds removed the reservation after the page said "not changed" (BS2). Two reservations already at one address lost one, and the put-back and the re-add the page advised were refused (BS3). It is now ONE `reservation-update` of the whole reservation, read from Kea first so that classes and options the form does not show are kept; a reservation that cannot be read first is not edited ("Jen could not read the reservation for <address> from Kea, so it was not changed."). Before anything is sent, where addresses are unique, another client's database reservation at the address refuses the Edit: "Kea holds two reservations for <address> in this subnet. Kea would refuse to write this one back, and it would be lost: remove one of the two first." A reply that never arrives says "Kea did not answer in time. The change to <address> may still be applied: check the reservation before editing it again." and nothing more is sent. A row Kea removed while refusing is added back from the original, with the two put-back sentences the page had. The Edit POST now asks for the file's reservations first, as the Delete does, so an Edit of a reservation held in both stores with `config-get` failing is refused and not applied to the table's twin (BS23). The form's Edit of a global reservation is refused with the Delete's sentence (BS11), and the bulk export refuses where the CSV export refuses, instead of writing the table's rows and dropping the file's silently (BS24).

Three smaller things belong to the same reading. The review's finding 3: `reservation-get-page` is sent no `operation-target`, since Kea ignores it there and its reference does not list it; a page of the file's source between pages of the database's is still left out. The review's finding 2: `kea_config_edit.add_reservations4` read no switch and refused a second client at a held address; it reads `ip-reservations-unique` from the configuration being changed, and a second reservation of one client in one subnet is refused whatever the switch says. Kea's own answer was measured (K5): two clients at one address in the file are accepted by `config-test`, `config-set` and `kea-dhcp4 -t` only with the switch `false`. And BS20: the Configuration Doctor gives no "same address" finding where its configuration says `false`; the identifier finding is unchanged. One rule now reads an identifier (`kea_config_edit.identifier_bytes`, below) in the two functions that built a key from a file reservation.

### An unreadable cycle never acts as "none" (BS7, BS8, BS21, BS22)

Q269's rule, applied to four more places. The alert cycle no longer adds a device it saw during an unreadable cycle to what marks a device as already seen, so the first readable cycle announces it, once (BS8, new in 7.3.0-beta.5; before, the device never got its `new_device` alert or its `device.first_seen` event); a device already known keeps its `last_seen` current, and a device whose reservation status is unknown is never announced as reserved or unreserved on a guess. The lease-history snapshot is not stored for a pass that could not read the reservations: it stored reserved 1 and dynamic 2 for a true 3 and 1 (BS21). The Problems sweep resolves nothing whose evidence is a reservation, and opens nothing from one, on an unreadable pass, and the 24-hour age rule does not close it either, so "held by another client" keeps its `first_seen` (BS22). The REST `/api/v1/timeline/<mac>` answers `"incomplete": true` and `"warning"` when the reservation could not be read, and the client page's DNS tab shows the same sentence where the reservation records would be (BS7).

### A hung Kea server (BS4, BS14)

`kea.get_active_kea_server` probed each server twice per call and stamped its cache with a time taken before the probes, so after a 20-second probe the cache was already stale and the next call probed again: a bulk release of 50 against a hung primary took 904 seconds and released 21. It asks each server once with a ten-second timeout, remembers a server that did not answer for the cache's whole life (the all-down fallback too), and stamps the cache when the answer arrived. Against a socket that accepts and never answers, ten calls in a row took 0.5 seconds where 7.3.0-beta.5 took 10. A server in `passive-backup` or `backup` is a state it rests in, so a change to a passive-backup pair no longer waits 15 seconds for a state it is already in and says it "had not returned to its HA state" (BS14).

### The starter configuration and identifiers Kea re-spells (BS5, BS9)

A starter `kea-dhcp4.conf` that names a MySQL database now lists `libdhcp_mysql.so` in `hooks-libraries`, once, by bare file name, exactly when a MySQL database is named. Without it kea-dhcp4 3.0.5 passed Jen's `-t` preview and refused to start ("unknown database type: mysql"). The page says "A passed test does not start Kea: after applying, check that the service is running." The 3.2.1 and 3.3.4 refusal of the starter's clear-text control-socket password is registered below.

BR4 compared identifiers by the bytes Kea reads, but with a reading that took `1:2:3:4:5:6` for `123456` (Kea runs `01:02:03:04:05:06`), a DUID `1:2:3` and odd-length hex such as `abc` (`0ABC`) for no identifier. Every Live API change with SSH and both switches was then refused for good for a file that spelled one that way (BS9). `kea_config_edit.identifier_bytes` is now the one rule, taken from what the daemon answered on 3.0.5, 3.2.1 and 3.3.4: text in single quotes is its UTF-8 bytes; a `0x` prefix and case are ignored; with a `:` or a space between groups each group is one byte and a one-digit group gets a leading zero; with no separator an odd count of digits gets one leading zero. A dash is not a separator: `kea-dhcp4 -t` refuses `aa-bb-cc-dd-ee-02`.

### The small rows

- **A scheduled backup whose Kea part fails** wrote a sentence longer than `backup_schedule.last_status` (255 characters; MySQL 8 refused it and the old success status stayed). The status is cut to 255 characters ending in "…" where it is written (BS27).
- **With no Kea database the Backups and Schedule tabs and the flash** called the Kea part "Kea reservations (IPv4 and IPv6) (/<unused db name>)". On a `kea-api` install it is "Kea reservations (IPv4, asked of Kea)", from one function (BS28).
- **"Kea pair"** said "...is more than a few seconds of DHCP explain" and "both servers" of three; the sentences are English and say "every server" (BS37).
- **Tests that let a broken product pass (BS31).** TXN-004's change-set restarts that bypass the pacing, an unreadable alert cycle advancing `last_seen_leases`, an export that loses Kea after page 1, and the `test_q269_h` case reader E named each have a test that fails when the reader's mutation is applied and passes without it. The compatibility test `test_12` paired reservation lists by position (BS46); its recorder pairs them by identifier now. Its recorded vector is not regenerated here: it can only be re-recorded against a real Kea by the compatibility workflow (`kea-compat.yml`, the artifact `kea-compat-<tag>`, `results/config-write-<version>.json`).
- **The three reds after the beta.5 tag (BS45, BS46, BS47)** were test defects: two were fixed on `main` before this beta, the third is the item above.

### Corrections of the notes of 7.3.0-beta.5

- **"BR16 was fixed with BR4" was not true (BS10).** After another tool's `config-set` and `config-write`, every Live API write with SSH is refused until Kea restarts: the file-time check reads the change as Jen's file having moved. It is still so, and registered.
- **The start-limit recovery named the units the wrong way round (BS30).** The troubleshooting entry, the upgrading page and `docs/ARCHITECTURE.md` told the operator to run `systemctl reset-failed kea-dhcp4-server` and called `isc-kea-dhcp4-server` the unit of older Ubuntu packages. On ISC's packages, which are where Kea 3 comes from, the unit is `isc-kea-dhcp4-server` (the dpkg records and unit files of the 3.0.5, 3.2.1 and 3.3.4 images say so, and they have no `kea-dhcp4-server`); `kea-dhcp4-server` is the distribution's own, older package. `CLAUDE.md` had the same sentence reversed. All are corrected, and the D2 unit's note with them.
- **The Verified counts of lanes N and H were taken on earlier files (BS41).** The controls were counted on 47 and 36 tests where the shipped files hold 50 and 38, and `232`, `1592` and `187 passed` have no kept log.
- **The "uses" paragraph counted by mixed rules (BS40).** `require_config_rows` has 14 calls in 7 files, `taken_by_another` 3 calls and `export_kind` 4; the entry counted a definition among the uses, and no whole-tree test held the 14 callers: it claimed a definition change without the guard `CLAUDE.md` asks for.
- **The admin guide printed the pause of a save as 1.6 seconds at 200,000 leases and "under 0.1 s" for a few thousand (BS39).** BR14 had corrected the first in the notes only. The guide and `docs/ARCHITECTURE.md` section 3.19 now say 0.45 to 0.49 seconds at 50,000 and 1.7 to 1.9 at 200,000, and 5.1 to 5.7 with a lease file that was not compacted; "under 0.1 s" had no measurement. The notice on the reservation form said "a second or two"; it now says "about half a second with 50,000 leases and up to two seconds with 200,000".
- **The admin guide offered the `kea-api` export to "a Kea with no hosts database" (BS38).** The code gives none there, and the README's "export leases" needs Kea's MySQL tables. Both say so now.
- **"Words a script may match" (BS42)** printed `NotReached` at the end of a row where it sits in the middle of the sentence, and `kea_changeset.py` cites section 3.18 for what section 3.20 measured. The first is corrected here: the bulk release's audit is `Released=<n> Errors=<n> NotReached=<names> by <user>`, so ` NotReached=<names>` comes before ` by <user>`. The second, and an unused `KEA_API_LABEL`, are registered.
- **BS29: a recovery bundle holds no Kea reservations of a hosts database,** and neither the Recovery tab nor the admin guide said so. The admin guide and the Recovery tab do now: its Kea part is the reference copy of Kea's configuration, which holds the reservations kept in the file, so restore the database's from a backup or an export.
- **BS6, which the beta.5 notes left out.** On the usual install (reservations in Kea's MySQL table) with Kea stopped, a release of a lease, one or in bulk, is refused with "Jen could not tell whether this client has a reservation: ..." where 7.3.0-beta.4 deleted the lease by SQL. The refusal is Q269's rule applied to the release: `require_config_rows` does not use the "file last seen empty" that the export and DDNS use. It is registered.

### Words a script may match

- **REST:** `GET /api/v1/timeline/<mac>` carries `"incomplete": true` and `"warning"` while the reservation could not be read (absent otherwise).
- **Pages:** "<unit> did not stay running after the restart (systemd says: <state>)"; the warning "<name>: Jen could not ask whether <daemon> stayed running after the restart"; the Edit's "Kea holds two reservations for <address> in this subnet. Kea would refuse to write this one back, and it would be lost: remove one of the two first.", "Kea did not answer in time. The change to <address> may still be applied: check the reservation before editing it again.", "Jen could not read the reservation for <address> from Kea, so it was not changed." and "Kea error: <text> - the reservation was not changed."; the restore's "not known" line and its summary ("..., N failed, M not known"); "A passed test does not start Kea: after applying, check that the service is running."; "Kea reservations (IPv4, asked of Kea)"; "Reservations could not be read, so their DNS records are not checked here: <sentence>" on the client page's DNS tab; Health's "Kea pair" sentences for a partner-down group and a count gap.
- **Flash lines:** the waited sentence now also appears on Restart Kea, a Config history restore, the Windows import and a certificate rotation.
- **Audit:** the detail of a `kea-api` restore's audit entry (`DB_IMPORT`, or `DB_IMPORT_FAILED`) carries `added=`, `skipped=`, `failed=` and `unknown=`.
- **Starter configuration:** with a MySQL database named, `hooks-libraries` names `libdhcp_mysql.so` once more, by bare file name.

### The definition changed, and its uses

"Which store a host command acts on" is now a definition: `host_writes._send` is the one sender and it names `database`; no route, plugin or service sends a `reservation-` command (KEASTORE-016's guard, now KEASTORE-021's). "What an identifier is" is `kea_config_edit.identifier_bytes`, read by the comparison of a file with the running configuration, the pairing of a list by identifier and the two builders of a key. "A restart succeeded" is `service_action`'s answer with `not_held` and `hold_unknown` (TXN-005). The registry has KEASTORE-021, KEASTORE-022 and TXN-005. The uses, counted over the whole tree: `host_writes.kea_add` has 7 callers, `kea_delete` 4, `kea_get` 2 and the new `kea_update` 1, and `tests/test_q270_r.py::TestEveryHostCommandNamesItsStore` walks the tree for any other sender; `identifier_bytes` is read by `kea_config_edit.reservation_identifier_hex` (3 callers), `host_set._hex_of` (1) and `kea_api_config`; `service_action(..., "restart")` is called outside the change set at 6 places in 3 route files, and each shows the waited sentence. The six layers for "a reservation is read, changed and put back in one store": live (the commands name the store), persisted (a failed update puts the row back from the original), derived (the lists and counts read the same store), delivered (the sentences and the restore's counts), restored (the restore of a `kea-api` file acts on the database only), exported (the export reads the database through Kea, as before).

### Registered, not fixed here

- **The cost of the reservations list where reservations are in both places** (lane M's measurement): with one reservation in Kea's file, a page of 25 by address reads the whole `hosts` table: 125 ms at 10,000 reservations against 2 ms with none in the file; 1.7 s at 100,000 against 15 ms (232 MB of process); 17.8 s at 1,000,000 against 0.15 s (1.9 GB); four loaders at 100,000 wait about 7 seconds each. A bounded merge is a change to the design of the door. The guidance, in the admin guide: keep the reservations in one place above about 10,000.
- **The starter configuration on Kea 3.2 and later:** kea-dhcp4 3.2.1 and 3.3.4 refuse its clear-text control-socket `password` at `-t` ("use of clear text 'password' is NOT SECURE"), with or without a database. Jen's preview shows the refusal and keeps "Write this config" disabled, so nothing is written that cannot start, but the starter cannot be used there with the direct control socket. What starts there needs the password in a file on the Kea host, which is a helper op.
- **A start limit used up by starts Jen did not send** (a person's, a second Jen's, systemd's own): Jen cannot see them, and a unit already `failed` needs `reset-failed`, which only a helper build could send. **A Kea host on the legacy path** gets no hold check, as said above.
- **BS6** as stated above. **BS10** as corrected above. **BS12** ("release it again when X answers" needs Servers, Sync first). **BS13** (two servers with no HA: "Kea pair" warns permanently and server 2's leases are invisible). **BS15** (a first server that never settles). **BS16** (only one server of a real pair configured in Jen: the partner keeps the lease). **BS19** (REST create and delete drop the change set's lines on success). **BS32** (Kea 3.0 after a refused `config-set`). **BS33** (the file proof's sentence can name a path, `always-send` or a logger's `maxsize`, that is not the difference it was asked about; a fix that hid it changed what the proof answers for a file Jen did not write, and was taken out). **BS34** (the Windows and ISC import skips `taken_by_another`). **BS35** (a release checkbox for a file-reserved client while the file cannot be read). **BS36** (the store's sentence flashed twice). **BS43** (pages that make their own `kea_command` calls still wait per call with a hung Kea). **BS44** (a `kea-api` file on a Kea with no hosts database reaches the confirmation page and is refused on submit).
- **Kea's own defect:** `reservation-update` removes a database row it then refuses to write (two rows at one address, the switch `true` or absent; 3.0.5, 3.2.1 and 3.3.4, MySQL and PostgreSQL). Jen cannot fix it and refuses before it sends.
- The observations BS47 to BS60 as the report states them.

**Verified.** Before filing, on two test machines (Ubuntu 24.04, Python 3.12; MariaDB on one, MySQL 8 on the second). The whole unit suite, `16 failed, 22459 passed, 197 skipped`: eight are that machine's own and fail on every tree there (it is no CI runner: `test_install_database` 2, `test_jen_update_root` 4, `test_kea_helper_investigation` 1, `test_no_shipped_symlinks` 1), and eight were older tests whose stand-ins did not answer what this release now asks: two of the certificate rotation counted the status asks of the hold check as steps of the rotation, and six replays of the recorded Edit answered its read of the reservation with nothing, so the Edit was refused. The stand-ins were brought in line and those files run again with the two files of this release they touch, on MySQL 8: `652 passed`. The whole suite was not run a second time after that (the change is to two test files). The browser journeys: `649 passed, 9 skipped`, the documentation screenshots `16 passed, 1 skipped`, the tour `1 passed`. bandit reported no new finding. The investigation model walk at 500 seeds: `1098 passed`. Under Python 3.10.12 in an Ubuntu 22.04 container, the 23 test files this release adds or changes or that read what it changed: `2894 passed, 2 skipped`. Against real systems, with nothing faked between Jen and Kea. The restart (BS1) on real systemd with kea-dhcp4 3.0.5 and 3.3.4: 7.3.0-beta.5 said "Kea restarted" for a configuration the daemon refused, left the unit `failed` and kept the new file; this release answered 400 in 17.8 seconds, rolled back, and the unit was `active` on the old file; a good save went from 1.2 to 4.9 seconds. The reservations on kea-dhcp4 3.0.5, 3.2.1 and 3.3.4 with a MySQL hosts database: the three reproductions of the outside review (a Skip that skipped a client only the file held, an Overwrite that failed on it, and a put-back that wrote the file's copy over the database's) each behave as reported on 7.3.0-beta.5 and are correct here; a file restored twice changes nothing the second time; six reservations of every identifier type round-trip into an emptied database. The Edit on 3.0.5: one `reservation-get` and one `reservation-update`, no delete, in Kea's own log; with two database rows at one address 7.3.0-beta.5 lost one for good and this release refuses and keeps both. A second client at a held address in the configuration file, over the API, on all three versions: refused by 7.3.0-beta.5 with the switch `false`, added here, and refused by both where Kea would refuse it. The page read with no target answers exactly the database's reservations on all three. What Kea answers to each host command with each target was measured first (216 cells, MySQL and PostgreSQL). Not run on a real Kea: the second client at a held address in File mode; BS9's comparison (it needs SSH to the Kea host; the unit tests hold it); the Edit on 3.2.1 and 3.3.4; PostgreSQL through Jen. BS17 was run with a reloaded module standing in for a restarted Jen. The compatibility workflow and the system scenarios have not run on this tree: they run after the tag.

## [7.3.0-beta.5] - 2026-12-04

**The fifth beta of 7.3.0: Jen no longer stops Kea by restarting it too often, an HA pair of Kea servers whose leases Jen reads from Kea is handled as a pair, and an install with no Kea database has an export, a backup and a restore. With it, the rows the pass on 7.3.0-beta.4 found (BR1 to BR53) that sit in this code.** One step (Q269). No migration, no helper build, no sudoers line. An install whose every reservation and lease is in Kea's MySQL database has nothing to do, with the one behavior change named in item 2 below.

**What an operator does or notices.**

1. **A server in File mode can no longer be stopped by a run of reservation saves (BR1).** In 7.3.0-beta.4 every save of a reservation kept in Kea's configuration file was a restart of Kea on a server in File mode. systemd refuses a sixth start of a unit inside ten seconds (`StartLimitBurst=5`, its own default, and what ISC's unit runs with) and leaves it `failed`, with no DHCP, until a person starts it; Jen's own rollback restart was refused the same way. Six quick saves, or six REST creates, did it. Now the one place Jen sends a restart (`kea_host.service_action`) sends at most four to one daemon of one server in eleven seconds. A fifth waits for the oldest to leave the window and is then sent; it is never refused, because a rollback must restart. A change that waited says so: "waited N s before restarting Kea. Restarting it more than a few times in ten seconds makes systemd refuse to start it." What this does not cover: a start Jen did not send (a person's, a second Jen's), and a unit whose own limit is tighter than five in ten seconds. If Kea is `failed` with `start-limit-hit` anyway, `systemctl reset-failed` and then `systemctl start` on the Kea host brings it back; Troubleshooting has the entry.
2. **An Add of a reservation at an address, or for a client, that already has a reservation in the same subnet is refused by Jen before Kea is asked, on every install (BR10).** The Add form shows a field error ("<address> is already reserved in subnet <n>", and the same for the client). The REST create answers 409 with that sentence. The CSV import already did this; the three now make the one check (`kea_store.taken_by_another`) over every source Kea reads: the table, the configuration file and a hosts database. Before, the form and REST accepted the second reservation and Kea did what it does with two. One exception, Kea's own: where the running configuration says `ip-reservations-unique: false`, Kea accepts two clients at one address, and so do the form, REST and the import (`kea_store.addresses_are_unique`; the import refused the second one before). A second reservation for the same client is refused either way.
3. **A decision is never made on a reservation list that could not be read (BR8, BR9, BR11, BR12, BR17, BR18, BR21, BR22).** See "The rule for an answer that could not be read" below. With Kea's configuration file unreadable for a moment, Jen now refuses, says so, or skips, where 7.3.0-beta.4 treated "could not read" as "has none".
4. **An HA pair whose leases are read from Kea is handled as a pair.** A release deletes the lease on every server. Health has a new check, "Kea pair". A configuration change is applied to one server, and the next waits until the first is steady again. See "An HA pair asked over its API" below.
5. **An install with no Kea database can export, back up and restore its Kea reservations.** A new export kind, `kea-api`, holds the reservations of Kea's hosts database as Kea gave them. The features that only work on Kea's MySQL tables say why they are not there. See "Export, backup and restore without Kea's MySQL tables" below.
6. **A starter configuration with no Kea database host writes a lease file.** The authoring page for a new `kea-dhcp4.conf` used to write a MySQL lease database whatever it was given. With no `[kea_db]` host it now writes `memfile` and the three command hooks, and says which it will write. With a host it writes what it always wrote.
7. **PostgreSQL as Kea's lease and hosts database is read through Kea, with no driver in Jen.** The compatibility workflow has a PostgreSQL leg for each Kea version. It has not run yet.
8. **Words a script may match changed.** They are listed under "Words a script may match" below.

### Restarts of Kea are paced (BR1)

The pass on 7.3.0-beta.4 reproduced the stop on kea-dhcp4 3.3.4 through Jen (seven Adds about a second apart: saves 0 to 3 restarted Kea, save 4's restart and its rollback were refused, saves 5 and 6 found it down, and the unit stayed `failed` for 46 seconds until the journal's own window ran out), and on 3.2.1 with the helper's own restart. The mechanism is as old as File mode (six subnet edits in ten seconds did it), but 7.3.0-beta.4 was the first to make a reservation save a restart.

`kea_host.service_action` keeps the times of the restarts it sent, by server and daemon, and holds a restart while four were sent in the last eleven seconds (`RESTART_BURST`, `RESTART_WINDOW`). The eleventh second is there because systemd counts a start when it happens, a moment after Jen asked. It waits only as long as the oldest needs to leave the window, and the answer carries `waited`. Every restart in the change set (`kea_changeset._restart`: the restart after a write, the restart of a rollback and the one of a put-back) goes through it. A restart that fails counts. A status, enable or disable is not paced. The fifth start of the five is left to systemd's own `Restart=on-failure`.

### The rule for an answer that could not be read

Most of the fail-closed rows had one shape. Kea's configuration file holds reservations, and `config-get`, which reads them, can fail for a moment (Jen holds a failure for ten seconds) while the reservations table or Kea's host commands still answer. Code then read "the file's reservations are unknown" as "the file has none". The rule, applied at one place each:

**A function that needs the file's reservations to decide or to change something refuses with the store's own sentence when it cannot read them. A function that only shows a list may show what it has, and says in the same answer that the file's reservations are missing. Nothing is cleared, deleted, released or announced on an unreadable answer.**

The one call is `kea_store.require_config_rows()`. What it changed:

- **Delete, bulk delete and REST delete of a reservation (BR9)** delete nothing while the file cannot be read: which source a row is in is not known, and a delete of a file reservation used to delete its database twin and say "deleted".
- **The Add form, the REST create and the import (BR10)** are refused with the sentence, and the import's dry run too.
- **A subnet delete (BR21)** is refused when the subnet might hold reservations in the file.
- **A release of a lease, one or bulk (BR22),** is refused with "Jen could not tell whether this client has a reservation: <sentence>" (bulk: "these clients"), where it used to release a file-reserved client's lease.
- **The stale-reservation alert pass (BR11)** changes no stored alert state and sends nothing, and logs one line. It used to forget the file-reserved clients and announce them again on the next pass.
- **The alert cycle (BR8)** keeps reading leases. With reservations unreadable it skips only what needs them (new-lease alerts that depend on "reserved", and the stale pass), leaves the last reading as it was so a lease that arrived meanwhile is announced as what it is, and logs one line. On 7.3.0-beta.4 an install with `reservations = no` and reservations unreadable stopped the whole lease half.
- **Investigation (BR17)** says "Reservations could not be read: <sentence>" where it said "No reservation.", on the client page, Trace, Timeline and Explain. `client_subject.load_reservations4` returns the list it always did plus an `unread` sentence; all of its callers say it.
- **The Configuration Doctor and Health (BR18)** say "reservations could not be read, so the reservation checks did not run". `health._doctor_hosts` returns `None` for "could not be read". The four checks that are about reservations are not run, every other finding still runs and shows, and the Health check is `warn` at best.
- **What shows a list (BR12)** shows what it has and the one sentence, "Kea did not answer, so reservations in its configuration file are not shown.": search, the dashboard's `/api/stats`, REST `/api/v1/reservations` and `/api/v1/subnets` (the last two with `"incomplete": true` and `"warning"`, which are absent when the answer is whole). **What leaves Jen whole** refuses instead: the CSV export and the DDNS reconcile refuse with the sentence when this process last saw at least one reservation in the file, or has not read it yet. When the last good read showed none in the file they go on, so a MySQL install keeps exporting with Kea stopped. The count is kept per server for the life of the process and nothing else clears it.
- **A bulk delete (BR40)** counts as deleted, and forgets the notes of, only what the change set found in the file and removed.
- **An Edit that loses a race to a delete (BR39)** shows an error line, "This reservation was deleted since this page was loaded. Nothing was saved.", and the list, where it showed a success line and the edit page of a reservation that was gone.
- **A REST create outside its subnet (BR36)** answers 400 with "<address> is not inside <subnet> (<cidr>)." before Kea is asked, whichever store it would have gone to (it was 409 for the file and 502 for a database).
- **A global reservation (BR23)** is not found on the form's delete, as the REST route already answered. It was deletable by its key on the form route though on no list.

### An HA pair asked over its API

Where more than one Kea server is configured and leases are read from Kea (the API engine), three things changed. An install that reads leases from MySQL, and a single server, send exactly the commands they sent before.

**A lease delete goes to every server.** `lease4-del` goes to each configured server, the active one first (`api_engine._delete_on_every_server`). A server that answers 0 or 3 is done; a server that did not answer is named: "The lease was deleted on <a>. <b> did not answer, and still holds it: Kea's servers copy leases to each other, so it can come back. Release it again when <b> answers." The release flashes it as a warning. A bulk release and "delete stale" say one line for the whole run, naming each server that missed and how many leases it still holds. The audit row of a release carries ` Servers=<name>:<0|3|none>,...` and the bulk release carries ` NotReached=<names>`. A fault of the active server is the error it always was and the partner is not asked.

**Health has "Kea pair" (`kea_pair`), right after the HA state check.** It asks each server's `status-get` once and, where leases are read from Kea, its `stat-lease4-get`. It is `ok` when every server answers and both are in `hot-standby` or `load-balancing`. It warns for a server that does not answer, a state that is not steady, one server in `partner-down`, both in `partner-down` ("both servers say the other is down and both answer DHCP; the lease list Jen shows is one server's"), and assigned counts for one subnet that differ by more than the larger of 10 addresses and one percent.

**A change to a pair is applied to one server at a time.** In the change set, after one server's commit (an API `config-set`, or a restart), the next server's waits until the first server's `ha-heartbeat` reports a state it rests in (`hot-standby`, `load-balancing` or `partner-down`), for at most 15 seconds, polling every half second. A server that answers with no HA state is not waited for, a single target never waits, and a rollback's put-back waits between servers too. On a timeout the change goes on with one line, "<name> had not returned to its HA state after 15 s".

The measurement behind it (`docs/ARCHITECTURE.md` section 3.20; kea-dhcp4 3.0.5 and 3.2.1, hot-standby and load-balancing): Kea's HA copies only the leases DHCP clients make, so a `lease4-del` on one server leaves the lease on its partner, which answers 0 to the same delete, and a sync (a restart, and a `config-set` is one) puts a deleted lease back. A `config-set` puts that server in WAITING for about two seconds with no DHCP from it, and the partner does not take over, so two at once left a pair with no DHCP for 4.5 to 6.5 seconds. On a real pair of 3.0.5, Jen's own release deleted a lease on both servers and it stayed gone through a restart of either; with one server killed the release said the sentence above and Health warned, and after it came back a second release answered `[3, 0]`.

**Not built:** the lease list is still one server's. After a link cut both servers can say `partner-down` and both answer DHCP from different lists, so Health warns and the page does not merge. A union of every server's list would double every read and needs a rule for which copy wins. A bulk release and "delete stale" ask a server that did not answer once, not once per lease: the leases after the first are reported as still held on it. Not measured: a firewall cut, `ha-maintenance-start`, TLS between the peers, an HA pair behind a Control Agent, and a pair whose leases are in a shared MySQL or PostgreSQL database.

### Export, backup and restore without Kea's MySQL tables

Which export an install writes is the store's answer (`kea_store.export_kind`), never a setting. Where reservations are read from Kea's MySQL tables it is the export of 7.3.0-beta.4, byte for byte (a test holds the record). Where they are asked of Kea and Kea's configuration names a hosts database it is the new `kea-api` export, version 1: a JSON envelope like the others whose `data.reservations` holds Kea's own reservation objects as `reservation-get-page` returned them, with `_meta.kea` (version and server), `row_counts` and `not_included`. The reservations in Kea's configuration file, IPv6 reservations and leases are not in it; Config history and the configuration backup hold the first. Where Kea names no hosts database the export button is replaced by "Kea keeps its reservations in its configuration file here; Jen's Config history holds them." and the scheduled backup skips the Kea part with one log line and one line in its result, never an error.

An export that could not read everything fails and leaves no file. A restore of a `kea-api` file sends `reservation-add` for each host, not atomically: a host Kea already has is skipped (with "Overwrite" it is deleted and added, and put back if the add is refused), the outcome is failed if any row failed, and it says how many were added, skipped and failed with the first ten failures. It runs only where reservations are asked of Kea and Kea names a hosts database. The wrong kind of file is refused with a sentence before anything is touched, both ways: a raw-table file on an install with no account on Kea's database, and a `kea-api` file on an install that reads Kea's tables. There is no dry run.

**What needs Kea's MySQL tables, and what each says without them** (`kea_store.supports`): migrating Kea's database, the repair of reservation identifiers and its Health check, restoring a raw-table export, exporting the lease table, and the "Kea database" ping. Each control is absent or disabled with one sentence ("<what> needs Kea's MySQL database, and this install reads Kea's reservations from Kea itself."), the route refuses with that sentence and never a traceback, and Health shows no row for a check that cannot apply (7.3.0-beta.4 showed a skipped "Kea database" row). The recovery bundle holds no Kea database part and is unchanged.

**Checked on this beta:** the export's envelope, its failure leaving no file, both refusals, the restore's counts, the guards and the starter configuration are tested without Kea. Two answers of Kea the restore relies on were measured on kea-dhcp4 3.3.4 with the host commands loaded and no hosts database: `reservation-get` of an absent host answers 3 ("Host not found."), and `reservation-add` refuses a reservation that carries `host-id` (result 1, "unsupported configuration parameter 'host-id'") before it looks for a database, which is why the restore removes that key. Not measured: the restore's adds against a real hosts database, and whether a host read from one carries `host-id`.

### Smaller rows of the pass on 7.3.0-beta.4

- **A hung Kea was never held (BR2).** The failure's time stamp was taken when the question started, so a Kea that took ten seconds to not answer was already expired, and every page asked again (the Reservations page waited 20 seconds). It is stamped when the answer arrives. On 7.3.0-beta.3 the same page answered in 0.2 seconds because it asked nothing.
- **A file in ISC's spelling was never "what Kea runs" (BR4).** `kea_api_config` compared a reservation list by position and strings byte for byte, but Kea lists reservations in ascending order of the identifier's bytes and spells `client-id`, `circuit-id` and `flex-id` as capital hex. A hand-written file was refused at every write and the refusal said to restart Kea, which never helped. Now each entry of the file is paired with the daemon's entry for the same identifier before the two are compared, and an identifier is compared by its bytes. Everything else of a reservation is compared exactly. A list whose identifiers do not pair one to one is still compared by position. This has been so since 7.0.0. BR15 (the switch from File to Live API after Jen's own File-mode write), BR16 (a change made outside Jen) and BR5 (a lost `config-set` reply whose new reservation sorts first, which then never settled) use the same comparison. What was tested: the comparison on the recorded shapes from 3.0.5, 3.2.1 and 3.3.4, and Kea's compatibility rows `test_16` (BR4) and `test_17` (BR5), which a real Kea runs in the compatibility workflow and which have not run yet.
- **A reservation with no address read as 0.0.0.0 (BR6).** A reservation that names only a hostname or a class has no address, and Health's Configuration Doctor failed each as "outside its subnet" and any two as "same address reserved twice". 0.0.0.0 or an empty address is now no address, for rows of the file and of the database.
- **Kea 3.0 can stop answering DHCP after a refused `config-set` (BR3).** A `config-set` that lands while Kea's lease file cleanup runs is refused with "unable to load leases from files while the lease file cleanup is in progress", and kea-dhcp4 3.0.5 then has no lease manager until the next good `config-set` or a restart (reader K, outside Jen and through it; 3.3.4 refuses cleanly). This is Kea's defect and Jen cannot fix it. When a `config-set` fails with that text, the line Jen shows now ends: "Kea 3.0 can stop answering DHCP after this error until its configuration is applied again. Save the change again in a minute, or restart Kea on that host." Only the set-failed path says it.
- **The compatibility pin (BR35).** `TestEveryFunctionIsCompared` was red because the five lease halves `sql_engine` gained in 7.3.0-beta.4 were compared with a real Kea nowhere. They now join the compared set with real calls. It runs in the compatibility workflow and has not run yet.

### Corrections of the notes of 7.3.0-beta.4

- **"Kea's configuration is asked for at most every ten seconds"** was false for a Kea that accepts the connection and never answers: it was asked again on every statement (BR2). Fixed above.
- **"What a change of the configuration file costs"** and its table were measured on 3.0.5 without clients. With DHCP clients on 3.0.5 and 3.3.4 the pause is 0.45 to 0.49 seconds at 50,000 leases and 1.7 to 1.9 at 200,000, and with an uncompacted lease file (four times the leases, `lfc-interval` 3600) it is 5.1 to 5.7 seconds at 200,000 (BR14).
- **"The Add and Edit forms say which before you save"** is true, and the Import says nothing before saving about a whole-configuration apply or a restart (BR20). That is still so, and registered.
- **The "uses" paragraph counted no plugin.** Five bundled plugins (ipam, network-discovery, watchdog, wol, dns-sync) read Kea's `hosts` table themselves and see no reservation in Kea's configuration file: IPAM calls a file-reserved address free, and with no Kea database two of them raise and three answer "none" (BR26). The plugins' own beta is the one after this.
- **"A hosts database in PostgreSQL ... is the work of the next beta" and "not met"** were wrong: PostgreSQL as Kea's hosts database works through Kea on 3.0.5 and 3.2.1 (BR51), and the compatibility workflow now has a leg for it.
- **BR37's words:** the "Add the lease commands hook" button's confirmation still says "Kea reloads it" where the button writes the file and restarts Kea, and the import's refusal for a transport failure still says "Kea refused it". Both are registered, not fixed here. The registry's KEASTORE-012 was written before reservations were read from Kea and is corrected by a sentence.

### Words a script may match

- **REST:** `GET /api/v1/reservations` and `GET /api/v1/subnets` carry `"incomplete": true` and `"warning"` while the file's reservations are missing (absent otherwise). `GET /api/stats` carries the same two fields. A create at a taken address or for a taken client answers 409 "<address or MAC> is already reserved in subnet <n>."; a create outside the subnet answers 400 "<address> is not inside <subnet> (<cidr>)."; a create or delete while the file cannot be read answers 503 with the store's sentence; `DELETE /api/v1/reservations/<key>` of a global reservation answers 404.
- **Pages:** the Add form's field errors "<address> is already reserved in subnet <n>" and "<MAC> is already reserved in subnet <n>"; "This reservation was deleted since this page was loaded. Nothing was saved."; "Jen could not tell whether this client has a reservation: ..." and "... whether these clients have a reservation: ..."; "Reservations could not be read: ..." on the client, Trace and Timeline pages; "reservations could not be read, so the reservation checks did not run" on Health and the Doctor; "Kea did not answer, so reservations in its configuration file are not shown." on search too.
- **Flash lines of a change set:** "waited N s before restarting Kea. Restarting it more than a few times in ten seconds makes systemd refuse to start it." and "<name> had not returned to its HA state after 15 s"; the BR3 sentence above on a failed `config-set`.
- **Release:** the sentence "... did not answer, and still holds it: Kea's servers copy leases to each other, so it can come back. Release it again when <name> answers." (plural for a bulk release); audit `RELEASE_LEASE` and `DELETE_STALE_LEASES` may end ` Servers=<name>:<0|3|none>,...` for more than one server; `BULK_RELEASE_LEASES` may carry ` NotReached=<names>`.
- **Health:** a new check id `kea_pair`, after `kea_ha_state`; `db_kea` and `kea_identifiers` have no row on an install that reads nothing from Kea's MySQL tables (`db_kea` was a skipped row).
- **Export:** kind `kea-api` (`database` field of the envelope, `kea_api_version` 1, `_meta.kea`, `not_included`), downloaded as `kea-api-export-<time>.json.gz`; audit `DB_EXPORT` names `kea-api`; a scheduled or manual backup on an install whose Kea names no hosts database says "<label>: skipped - Kea keeps its reservations in its configuration file here; Jen's Config history holds them."; a refused import audits `DB_IMPORT_FAILED` with "refused; nothing was changed" or "Kea could not be asked; nothing was changed".
- **Starter configuration:** with no `[kea_db]` host `lease-database` is `{"type": "memfile", "persist": true, "lfc-interval": 3600}`, there is no `hosts-database`, and `hooks-libraries` names `libdhcp_lease_cmds.so`, `libdhcp_host_cmds.so` and `libdhcp_stat_cmds.so` by bare file name.

### The definition changed, and its uses

"The file's reservations are known" is now a definition, `kea_store.require_config_rows()` (raise), `refuse_if_file_may_hold()` (raise only where a file last seen with reservations may hold some) and `config_reservations_unread()` (the sentence for a list). Its uses were read in the whole tree, and a test holds each caller (`tests/test_q269_n.py`, `TestInvestigationSaysSo::test_every_caller_of_load_reservations4_says_so` and `TestAddAndImportAskEverySource::test_the_three_make_the_one_check`). The six layers for "a reservation could not be read": live (the door raises, `host_set.config_part`), persisted (nothing is stored on an unreadable answer: the alert state is left as it was), derived (the Doctor's findings and the counts are not computed), delivered (the sentence, the REST fields and the 503), restored (not applicable: nothing is written), exported (the CSV is refused, never shorter).

### Registered, not fixed here

By decision, each with the row: BR7 (the import through `reservation-add` is not atomic, and a hung Kea costs ten seconds per remaining row), BR13 (two hosts databases, one read-only), BR20 (the Import's silence before saving), BR24 (two writable hosts databases list every reservation twice), BR25 (a delete's audit detail lost the identifier), BR26 (the plugins), BR27 and BR28 (registry tests that a named mutation survives), BR29 (an import into the file is quadratic in CPU, 190 seconds at 20,000 rows), BR30 and BR38 (collation differences between the rows implementation and the database), BR31 (a POST with no `seen` field overwrites unchecked), BR32 (the export has no `source`), BR33 (a permuted wrong database leaves notes hidden until Health or the dashboard runs), BR34 (a File-mode Edit on two servers writes server 1's reservation over server 2's), BR37 (the two wordings above), BR41 (a refusal sentence shown to a restricted admin can quote a hidden subnet's value), BR19's non-comparison part (a hand file edit inside Jen's window leaves the daemon, the file and Config history disagreeing, and the line "ROLLBACK FAILED" can appear when nothing was rolled back), and the observations BR42 to BR53 as the report states them.

From the lanes: a subnet reservation on a global reservation's address is accepted silently (the other half of BR23); `client_subject` labels a file reservation "host database"; the stats pages other than `/api/stats` and `/api/v1/subnets` do not carry the sentence; the Configuration Doctor has no finding for a missing lease commands hook (Health's hooks row names it); a hosts database asked through Kea with leases in MySQL has no lease export; the union of every server's leases for a pair; `_wait_for_ha` treats a transport fault as "not yet", so a multi-server install without HA that restarts slowly gets the timeout line; `kea_pair` warns on one server in `partner-down` as well as on both.

**Verified.** Before filing, on the test machine (Ubuntu 24.04, Python 3.12, MariaDB). The whole unit suite ran twice. The first run, `14 failed, 22299 passed, 197 skipped`: eight are that machine's own and fail on every tree there (it is no CI runner: `test_install_database` 2, `test_jen_update_root` 4, `test_kea_helper_investigation` 1, `test_no_shipped_symlinks` 1), and six were this release's (a British spelling in a new test, an `id` on a hint that a template test refuses, the new export's write missing from the reviewed list of private writes, two counts of the door's call sites, and inline styles on the new card). Each was fixed. The second run, after the changes that followed, `10 failed, 22309 passed, 197 skipped`: the same eight, and two older tests that pinned what this release moved on purpose (the fields kept of Kea's configuration reply, now three, and the count of inline styles on the Kea export card, now none); both were brought in line and their files run again with the database page's, `232 passed`. Nineteen files around the last changes: `1592 passed`. The browser journeys as CI runs them, on the first tree and again on the later one: `649 passed, 9 skipped` both times; the screenshots `16 passed, 1 skipped`; the tour of every page for every account `1 passed`. The investigation model walk at 500 seeds, `1098 passed`, and the snapshot model walk at 500 seeds, `513 passed`. Bandit against the baseline, no new finding. Under Python 3.10 (Ubuntu 22.04), sixteen test files this release adds or changes: `1 failed, 1610 passed`, the one being the style count above. As controls, each part's new tests against the product of 7.3.0-beta.4: the pacing, the hung Kea, the comparison and the Doctor `34 failed, 12 passed` with 15 errors; the fail-closed rows `37 failed, 10 passed`; the pair `23 failed, 4 passed` with 9 errors; the export and restore `41 failed, 4 passed`. The tests that passed there assert what did not change.

**On real systems.** The restart pacing on real systemd (kea-dhcp4 3.3.4 in a container with no network, ISC's unit, File mode, seven reservations saved as fast as the form answers). 7.3.0-beta.4: the fifth save, 6.4 seconds in, answered 400, systemd logged "Start request repeated too quickly", and Kea stayed `failed` through the 46 seconds watched. This beta: all seven saves answered, the fifth waited 6.5 seconds and said so, Kea was `active` after each save and through 54 seconds, the journal has no start-limit line, and all seven reservations are in the file and in the running configuration. The pair's measurements are in `docs/ARCHITECTURE.md` section 3.20.

**Not run before filing.** The compatibility workflow's new rows and its PostgreSQL legs, and the system tests' lease-file job, run against real Kea only in their own workflows and have not run yet. MySQL 8 and the other CI legs run on the push. The restore's adds were not run against a real hosts database.
## [7.3.0-beta.4] - 2026-12-03

**The fourth beta of 7.3.0: Jen reads and writes reservations wherever Kea keeps them. A reservation in Kea's configuration file is on every page beside the ones in a database, an install with no Kea database has working Reservations pages, and a hosts database Jen has no account for is read through Kea. With it, the rows the passes on 7.3.0-beta.2 and beta.3 registered that sit in this code.** One step (Q268). Migration 43. No helper build, no sudoers line. An install whose every reservation is in Kea's MySQL database has nothing to do, and runs the statements it always ran.

**What an operator does or notices.**

1. **Nothing, on the usual install.** If Kea's configuration file holds no reservation and `[kea_db]` holds Kea's reservations, every page reads the table as it did.
2. **Reservations in Kea's configuration file are shown.** Kea reads reservations from its configuration file on every install, beside its database. Jen now lists them, with a "config file" badge, counts them on Subnets and the dashboard, marks their clients as reserved on Leases and Devices, and finds them in search, Explain, DDNS Reconcile, the IP map, the alerts and the REST API. Until this release Jen did not see them at all, and "Use next free" was the one place that knew of them.
3. **An install with no Kea database has Reservations.** List, add, edit, delete, bulk delete, export and import work against Kea itself. 7.3.0-beta.2 and beta.3 answered those pages with a sentence.
4. **Saving a reservation that is in the configuration file applies Kea's whole configuration.** Kea answers no DHCP request while it does: a moment on most networks, about half a second with 50,000 leases, a second or two with 200,000. On a server in File mode it is a restart of Kea. The Add and Edit forms say which before you save. An import or a bulk delete is ONE such change however many rows it carries. See "What a change of the configuration file costs" below.
5. **A CSV import goes through Kea.** On an install with a hosts database each row is now Kea's own `reservation-add`, where it was a row written straight into Kea's table. Kea checks each one and a refused row is named with its line. An import in which any row was refused is audited as `IMPORT_RESERVATIONS_FAILED`. It needs the host commands hook, as adding one reservation always did.
6. **The CSV export has two more columns, at the end:** `identifier_type` and `identifier`. With them an export and an import keep a reservation by client identifier, DUID, circuit id or flex id as what it is (BQ13). The `mac` column is unchanged; a file without the new columns imports as before.
7. **Settings, Kea, "Where Kea keeps its data" can change where reservations are read,** by a checked change like the one for leases, and shows how many reservations the configuration file holds and where a new one is written.
8. **Health has one new check, "Leases Kea stops on",** and its "Reservation notes" check says more. See "The rows of the two passes".
9. **A stale page no longer writes over a newer change.** An Edit form or a Delete button that was drawn before someone else changed the reservation is refused with "changed since this page was loaded" (BQ8, BQ9).
10. **The setup wizard's Connect step no longer drops a working Kea database** when its host field is cleared: it asks first (BP38).
11. **Words a script may match changed.** They are listed under "Words a script may match" below.

### Where a reservation is, and how Jen reads it (Q268)

Kea keeps reservations in two places at once: its configuration file (`Dhcp4.reservations` for its global ones, and each subnet's own `reservations`) and a hosts database, when its configuration names one. Jen read the second only, and only from MySQL.

Every reader of reservations in Jen already ran a named statement of one module (the work of 7.3.0-beta.1). This release writes each of those statements a second time, in Python, over rows: the reservations of the configuration file from `config-get`, the reservations of a hosts database from Kea itself (`reservation-get-page`), and, where `[kea_db]` holds Kea's reservations and the configuration file holds some too, the `hosts` table read whole. So no reader changed, and none knows where Kea keeps a reservation. Which of the two answers:

| `[kea_db]` says the reservations are | Kea's configuration file holds | The pages are answered from |
|---|---|---|
| in the database | no reservation, or Kea did not answer | the table's own SQL, as 7.3.0-beta.3 |
| in the database | one or more | the table read whole, plus the file's |
| not there, or no database | anything | the file's, plus a hosts database asked through Kea when Kea names one |

Kea's configuration is asked for at most every ten seconds. **With Kea silent,** an install that reads its reservations from the database shows the database's and says "Kea did not answer, so reservations in its configuration file are not shown"; an install that must ask Kea answers with a sentence. A reservation read that could not be made is never shown as "no reservations", and a condition of a list that the new implementation does not know is an error, never "every row".

**The same client in both places.** Kea uses the configuration file's reservation. The list shows the database's too, marked "not used by Kea", with no actions; every count and every "is this client reserved" answer leaves it out.

**Which engine reads Kea's database reservations is still `jen.config`'s** (`[kea_db] reservations`). Kea's answer adds rows and tests a superadmin's checked change; it never chooses.

**A hosts database with no account for Jen** (PostgreSQL, or MySQL that Jen is given no credentials for) is read and written through Kea: `[kea_db] reservations = no`, or no `[kea_db]` at all. It needs the host commands hook. It was built against a stand-in and a MySQL hosts database; PostgreSQL itself is the work of the next beta.

### Writing a reservation (Q268)

A reservation is written where Kea reads it from. **In a hosts database** it is Kea's own host command, as it always was; those commands are now sent from one module and from no route. **In the configuration file** it is a change of Kea's configuration through Jen's own change set: planned, tested, written, verified, recorded as one revision in Config history and put back on a failure, on every server and on either write mode. Jen never uses Kea's "memory" target for it: that changes the running configuration behind the change set, which would then read Jen's own reservation as a stranger's change. A new reservation goes to the hosts database where Kea has one, else to the configuration file. An edit of a file reservation replaces it in place and keeps everything the form does not show (its classes, boot fields, every option but the DNS servers, its user context).

The Windows DHCP import writes its reservations the same way.

### What a change of the configuration file costs

Measured on kea-dhcp4 3.0.5 with a lease file (memfile), before this was built, adding one reservation each time:

| Leases | Reservations in the file | One `config-set` | DHCP silent for |
|---|---|---|---|
| 0 | 0 | 0.005 s | not seen |
| 50,000 | 0 | 0.36 s | 0.36 s |
| 0 | 2,000 | 0.13 s | 0.16 s |
| 50,000 | 2,000 | 0.47 s | 0.48 s |
| 200,000 | 2,000 | 1.6 s | 1.6 s |

Kea reloads its lease file and every hook library on each `config-set`, answers no DHCP packet meanwhile, and mostly loses the packets that arrive in that time; a client retries. No lease is lost. That is why one action is one change set. Not measured: Kea 3.2 and 3.3, a lease file with LFC enabled, an HA pair. `docs/ARCHITECTURE.md` section 3.19 has the record.

**A second finding, on a real Kea:** `reservation-get-page` does not obey the source it is asked for. kea-dhcp4 3.0.5 pages through its configuration file first and its hosts database after it, whatever target is named, and with no hosts database it answers the file's reservations for "database" too. What tells them apart is each page's own source number. So Jen takes the file's reservations from `config-get` only, asks Kea for database reservations only when Kea's configuration names a hosts database, and keeps only the pages that come from one.

### The rows of the two passes

- **A note keyed to the wrong reservation, for good (BQ1).** If `[kea_db]` named another database when 7.3.0-beta.3 first matched the notes to their reservations (or after a restore of an older backup), each note took the key of that database's reservation with the same row id, and correcting `[kea_db]` repaired nothing. **Migration 43** adds `reservation_notes.matched_on`: the database a note's key was read in. When `[kea_db]` later names a different database, the notes Jen matched (never one a person has saved since) are matched again from their row ids, and Health says how many. The 7.3.0-beta.3 notes said correcting `[kea_db]` repairs the notes; from this release it does.
- **Identifiers of 129 to 255 bytes (BQ3).** Kea stores client identifiers that long, and such a reservation had no key: no edit, no delete, no note. The key now reaches 255 bytes; migration 43 widens `res_key` to 532 characters.
- **Bulk delete answered a hidden reservation differently from none (BQ2).** A subnet-restricted admin could learn whether a client was reserved in a subnet they may not see. Both are now the same silence.
- **"Leases Kea stops on" (BQ5).** While a lease row with no hardware address makes Jen refuse to ask Kea, Health now names it, with the count and the query that finds the rows, and the Reservations list says the store's own sentence where it said "check server logs".
- **Events of a reservation that is not by hardware address (BQ6, BQ7).** An address's Timeline listed every such event from every address; and a hardware address longer than six bytes lost its event row. Both fixed: an event with no hardware address matches by its own address only, and an identifier that is not six bytes is carried in the event's detail.
- **A stale form (BQ8, BQ9).** Described above.
- **Notes with no reservation (BQ10).** Health counts them and says so; the repair of identifiers no longer leaves a repaired reservation showing another's note.
- **The new row id is read by key, not by address (BQ12),** so with two reservations on one address the first one's note is no longer deleted by an add.
- **Export then import keeps the identifier's type (BQ13).** Described above.
- **"Add the lease commands hook" (BP5, BP12).** With no server Jen can change, it now says so and writes no audit row; a server that already has the hook is skipped and the others are changed, so a pair with the hook on one server can be completed.
- **The store's own sentence (BP8)** is shown on DDNS Reconcile, Reports and About where they said "check server logs" or nothing.
- **The IPv6 reservation pages (BP9)** are no longer closed with the IPv4 ones on an install with no IPv4 Kea database, and a viewer gets the answer of their role first (BP23). The export answers a sentence and a redirect, never an HTML page with status 200 (BP32).
- **Databases, Connections (BP13)** says when Kea was not asked. **The wizard's Connect step (BP38, BP39)** asks before it drops a database, and rewrites the two store switches only when the database's address changed.

### What the notes of 7.3.0-beta.3 said that was not so

- **"Correcting `[kea_db]` repairs the notes."** True only of notes that had not been matched yet (BQ1, above). Fixed here.
- **"Words a script may match" said `EDIT_RESERVATION` carries an empty `MAC=`.** It carries no MAC at all (`hostname=` only). A `DELETE_RESERVATION` of a reservation that is not by hardware address carries `MAC=` with nothing after it (BQ15).
- **The docs called the button "Add the lease hook".** It is "Add the lease commands hook". It restarts Kea (it writes the file); the pass's reading that it reloads was not so (BQ16).
- **"Databases, Connections write both switches when a database is named"** is true only when a database is FIRST named and Kea answers (BQ17).
- **The API docs named the delete's parameter `{key}`;** the specification says `res_key` (BQ18).

### Registered, not fixed here

- The guard against a lease Kea stops on still cannot see a row in a database Jen cannot count, or one written between its count and the command (BQ4). Where Kea's row ids are reused after its `hosts` table is rebuilt, a note can still follow a row id to an unrelated reservation (BQ11); migration 43's column narrows it to one database.
- From the pass on 7.3.0-beta.2, in the lease engine and the connection pools: BP3, BP4, BP6, BP10, BP11, BP14 to BP17, BP19, BP20, BP22, BP25, BP26.
- A reservation by client identifier, DUID, circuit id or flex id still shows its first six bytes in the list's MAC column.
- The system tests have no stack with a lease-file Kea yet; it comes with the next beta. What stands in for it here is named under "Verified".
- The statement that wrote an import's rows straight into Kea's table is still in the store module; nothing calls it.

### Words a script may match

- **CSV export:** two columns added at the end, `identifier_type` and `identifier`. A script that reads columns by position up to `notes` is not affected; one that checks the header line is.
- **Audit:** `IMPORT_RESERVATIONS` detail is now `Added=<n> Failed=<m>` (it was `Added <n> by <user>`); `IMPORT_RESERVATIONS_FAILED` is new. `SAVE_KEA_STORE` also carries `reservations=<database|kea>`. `ADD_KEA_HOOK` is written only when a server was changed. The bulk export's row counts the rows written.
- **REST:** every reservation has `source` (`database` or `config`). `DELETE /api/v1/reservations/<row id>` answers 409 with a sentence on an install that does not read reservations from Kea's database. A create that the configuration file refuses answers 409 with the change set's lines; a delete it refuses answers 502. The 404 of an unknown key echoes at most 80 characters of it.
- **Pages:** an Edit POST or a Delete with a stale `seen` field answers a refusal (a redirect with a message; for htmx, 409 with a row). A POST with no `seen` field is accepted, so a script that posts the form keeps working. `GET /reservations/export` on an install with nowhere to read reservations from answers 302 with a message.
- **The setup wizard:** a Connect POST with the database host cleared, on an install that has one, writes nothing and no `SETUP_WIZARD` row until it is confirmed (`continue_without_kea_db=1`).
- **Health:** a new check id `leases_kea_stops_on`, after `db_kea`.

**Verified.** Before filing, on the test machine (Ubuntu 24.04, Python 3.12, MariaDB): the whole unit suite, `20 failed, 22102 passed, 180 skipped`. Eight of the 20 are that machine's own and fail on every tree there (it is no CI runner: `test_install_database` 2, `test_jen_update_root` 4, `test_kea_helper_investigation` 1, `test_no_shipped_symlinks` 1). Twelve were older tests that pin a count or a list this release moved on purpose (the statements that name the current-lease condition, the call sites of the change set, the endpoints of Settings, three notices classed as field hints); each was read, brought in line, and run again with every test that reads the same templates: `5 failed, 4771 passed, 7 skipped` over 73 files, four of the five that machine's own and the fifth a style test that reads the stylesheet's own rule for a field hint, to which the notices' rule had been joined; the notices have a rule of their own, and the tests that read that template then ran again, `4 failed, 3440 passed, 7 skipped`, the four the machine's own. The browser journeys as CI runs them: `1 failed, 648 passed, 9 skipped`, the one being the measured height of Settings, Kea, which is taller by the reservations' lines and was recorded as the earlier cards were; the screenshots `16 passed, 1 skipped`; the tour of every page for every account `1 passed`; then the height test and the reservation journeys again on the final tree, `69 passed, 7 skipped`. The investigation model walk at 500 seeds, `1098 passed`, and the snapshot model walk at 500 seeds, `513 passed`; bandit against the baseline, no new finding. Under Python 3.10 (Ubuntu 22.04), thirty-three files this release adds or changes: `2939 passed`. As controls, each lane's new tests on the product of 7.3.0-beta.3: the routes' tests `63 failed`, the notes' and Health's `29 failed` with 13 errors, the small rows' `16 failed`.

The reservation record of 7.3.0-beta.1 was replayed twice with the reservations served by a stand-in Kea, once as a hosts database and once as the configuration file: 89 captures each, 44 and 40 answer exactly what the MySQL table answers, and each of the others differs for one of eight named reasons. That replay found one fault before filing: the stale-reservation alert read the table directly on an install that asks Kea. Fixed, with its test.

Against a real kea-dhcp4 3.0.5 with nothing faked. A Kea with a lease file and no database, Jen with no `[kea_db]`: the list with its badges; an add is one `config-set`, is in Kea's running configuration and in its file, is one Config history revision, and is there after a restart of Kea; an edit keeps every other key of the reservation; a second change right after is not taken for a stranger's; a 500-row import is ONE `config-set` (0.44 s); a bulk delete of 100 is one; delete by the button and by REST; the dashboard, Leases, Subnets, Devices, search and one cycle of the alert loop. A Kea with a MySQL hosts database and two reservations in its file: both on one list, the twin marked, each client counted once, database writes sent as host commands and file writes as `config-set`. That run found two faults before filing. Kea answers `reservation-get-page` with the file's reservations first whatever source is asked for, even with a hosts database, so an install that asks Kea listed every file reservation twice; Jen now keeps pages by Kea's own source index. And with Kea stopped the list said its sentence and also "No reservations". After both fixes the cells were run again on the real Kea: the list of an install that asks Kea equals the list of one that reads MySQL, field by field; 1,200 database reservations cross a page with none twice; with Kea stopped the list says it could not be read.

**Not run before filing:** MySQL 8 for migration 43 (CI's MySQL 8 leg is its first); the eight write tests of the compatibility workflow's new step against Kea in a container (two read tests of that file passed on the real Kea above); Kea 3.2 and 3.3 for anything of this release (the compatibility workflow runs after the tag, as it always does); a hosts database in PostgreSQL; the system tests' stack with a lease-file Kea, which does not exist yet; the whole unit suite on the last commit (it ran before the twelve tests and three notices were brought in line; what those touch was run after).

## [7.3.0-beta.3] - 2026-12-03

**The third beta of 7.3.0: a reservation is named by its key, the same name on every store Jen will read, and the note Jen keeps for it is held by that key. Two faults the pass on 7.3.0-beta.2 found are fixed: Jen no longer asks Kea for a lease that stops Kea, and Health no longer says "Kea database: FAIL" on an install that has none.** One step (Q267). Migration 42. No helper build, no sudoers line. An install on Kea's MySQL database upgrades with nothing to do.

**What an operator does or notices.**

1. **Nothing, on the usual install.** Reservations, their notes, the list, edit, delete, import and export work as they did. A reservation's page is now at `/reservations/edit/<key>`, where the key is the subnet id, the identifier's type and the identifier (`30~hw-address~aabbccddeeff`). A bookmark to `/reservations/edit/<number>` is redirected.
2. **A note is matched to its reservation once.** Notes written before this release are held by a row id of Kea's database. The first time the Reservations list, an edit, an export or Health is opened after the upgrade, Jen reads each note's reservation from Kea's database and gives the note its key. It needs Kea's database to answer; until it does, the notes wait and Health says how many.
3. **Health has a new check, "Reservation notes".** Green when every note is on its reservation. It also says how many notes belong to reservations that are no longer in Kea's database (deleted outside Jen): they are kept and shown on no page, as before.
4. **A reservation by client identifier, DUID, circuit id or flex id is edited and deleted as what it is.** See "A reservation that is not by hardware address" below: until this release an edit or a delete of one failed with Kea's "not found".
5. **Jen does not ask Kea for a lease that stops Kea (BP1).** See below. If you changed, or were about to change, where leases are read to "Kea itself" on a Kea whose leases are in MySQL, upgrade first.
6. **Health no longer says "Kea database: FAIL" on an install with no Kea database (BP2).** The check is skipped there, with the reason.
7. **The REST API gives every reservation a `key`, and deletes by it.** `DELETE /api/v1/reservations/<key>` is new. `DELETE /api/v1/reservations/<host id>` works as before.
8. **Words a script may match changed.** They are listed under "Words a script may match" below.

### A reservation's key, and its note (Q267)

Kea names a reservation by its subnet, the type of its identifier and the identifier; that is its unique index in a database and the only name it has in a configuration file. Jen named it by `hosts.host_id`, the row id of Kea's MySQL database: in URLs, in the bulk forms, in the REST delete and in the table of its notes. A row id exists on one store only, and Kea gives a reservation a new one each time Jen edits it (an edit is Kea's delete and add), so every edit had to move the note to the new id, and a failure between the two left a note on a row that no longer existed (the fault 4.4.0 fixed once).

From this release the name is the key, `<subnet id>~<identifier type>~<identifier in hex>`, made in one place (`kea_store.reservation_key`). Edit, delete, bulk delete and bulk export are addressed by it. An edit changes no part of the key, so a note is never moved by one. The row id is still kept beside the note on an install that reads reservations from Kea's database, until 8.0.

**Migration 42** adds `reservation_notes.res_key` (278 characters, the longest key there is: ten digits of subnet id, the longest type name, 128 bytes of identifier in hex; ascii and binary, so its unique index is 278 bytes), its unique index, and lets `host_id` be empty. Three statements, each with its own guard; it touches no row and does not need Kea's database.

**The match is not part of the migration**, because a migration cannot depend on Kea's database being up. It runs when a note is next read or written and a note is found waiting: one indexed question when none waits. So there is no startup step and no flag, and a restore of a backup made before this release is followed by the next read the same way. Each note is moved on its own guard, so two passes at once, or one that stops half way, leave every note either as it was or done. A database that does not answer marks nothing: the notes wait. A note whose reservation is not in Kea's database is kept and marked, never deleted; Health looks for those again each time it runs, so a `[kea_db]` that named the wrong database at the time is repaired by correcting it.

**The identifier repair** (Databases, Import, Check reservation identifiers) changes a reservation's identifier, which is a new key: the note of each repaired reservation follows it.

**The table is named in one module** (`jen/services/reservation_notes.py`), and a test reads the whole tree for any other statement over it.

### A reservation that is not by hardware address

The Reservations list has always shown every reservation of a subnet, of any identifier type, and has always sent each one to Kea as a reservation by hardware address with the first six bytes of its identifier. For a reservation by client identifier, DUID, circuit id or flex id that was wrong in two ways. A delete asked Kea for a reservation that did not exist, and failed with Kea's own "not found". An edit begins with the same delete, so it stopped there with "the reservation was not changed". And where the first six bytes did name a reservation by hardware address in the same subnet, the delete and the edit acted on that one.

Kea is now told which reservation by the key's own type and whole identifier, for edit, delete, bulk delete and the REST delete. The list still shows the first six bytes in its MAC column for such a reservation; showing each type as what it is belongs to the next step, with the reservations of Kea's configuration file. An event and an audit row carry the hardware address of a reservation by hardware address, and an empty one for any other type, where they carried the first six bytes.

### Jen does not ask Kea for a lease that stops Kea (BP1)

The pass on 7.3.0-beta.2 found that kea-dhcp4 3.0.5 and 3.2.1 abort (an assertion on a null hardware address, then `status=6/ABRT`) when `lease4-get` or `lease4-get-page` returns a lease whose `hwaddr` is NULL in Kea's MySQL lease table. Jen's lease reading from Kea itself uses those two commands, and the checked change "read leases from Kea itself" sends one first: on a Kea with one such row, the button stopped the DHCP server.

Kea's own source says it writes NULL only for a lease that has no hardware address object at all, and writes an empty value for a client that sent none; `lease4-add` refuses a lease without one. So such a row comes from a hand edit, from a tool that writes the table, or from a restored table. It is rare, and the consequence is the worst a click in Jen can have.

Where `[kea_db]` names a database, Jen now counts such rows before every lease command that reads, and with one present it does not ask Kea: the page, or the checked change, says "N leases in Kea's database (the table lease4 in [kea_db]) have no hardware address, and Kea 3.0 and 3.2 stop when they are asked for such a lease. Jen did not ask Kea. Find them with: SELECT INET_NTOA(address) FROM lease4 WHERE hwaddr IS NULL". The change writes nothing. An install that reads leases from Kea's database is not touched: it never asked Kea for a lease. An install with no Kea database has no such table. Registry: KEASTORE-014.

### Health on an install with no Kea database (BP2)

7.3.0-beta.2 made an install with no Kea database a supported one, and its Health page still ran `SELECT 1` against a database that was not configured and showed "Kea database: FAIL, unreachable". The check is now skipped there with "no Kea database is configured ([kea_db] host is blank): Jen reads Kea itself". A database that is named and down still fails.

### What the notes of 7.3.0-beta.2 said that was not so

- **"A page that could not read Kea's leases says why."** True of the Leases page, Subnets, Devices, search, the dashboard and the REST API. DDNS Reconcile, the Reservations list when its leases come from Kea, Reports and About still answer with their own general sentence or with nothing, and a bulk release counts such a lease as "failed or skipped" with no reason (BP8, BP10).
- **"Every answer equals the record."** Both engines list the same leases. Where two leases have the same value in the column a list is sorted by, the two engines put them in a different order, so the second page of a list, or a REST `limit`, can hold different leases on the two (BP7). It is not fixed here.
- **An install with no IPv4 Kea database and a working `[kea6_db]`** loses its IPv6 reservation pages too: the whole Reservations section is refused together (BP9). Said as a decision in the entry of the Q, and left out of the notes.
- **Leases released before the upgrade to 7.3.0-beta.2** stay in state 1 until they expire, and the Problems page lists them until then (BP31).
- **"Words a script may match"** left out: on an install that reads no reservations, `GET /reservations/export` answers the Reservations page (200, HTML) and not a CSV file; the wizard writes a `SETUP_WIZARD` connect row with no `kea_db=` when it comes back to ask about the database, and a second row when "continue without" is chosen; saving a database under Databases, Connections writes the two switches and its audit row names the host only (BP40).
- **`docs/upgrading.md`** said of 7.3.0-beta.1 that Jen may leave one ERROR line in Kea's log; it is up to four (the CHANGELOG of beta.2 said so, this page did not). **`docs/ARCHITECTURE.md`** section 3.18 still described the first step of beta.2. **`docs/admin-guide.md`**'s Health table listed the lease hook as always checked and had no row for "Where Kea keeps its data". **`docs/troubleshooting.md`** had nothing on the lease hook or the install with no database. All corrected (BP18).
- **The hand-written value** that makes Jen read leases from Kea itself is `[kea_db] leases = no`. Any word that is not `no`, `false`, `off` or `0` means yes, so `leases = kea` written by hand means the database (BP21). The card is the way to change it.

### Words a script may match

- **Reservation URLs:** `/reservations/edit/<key>` and `/reservations/delete/<key>`. `/reservations/edit/<number>` answers 302 to the key's URL; a POST to `/reservations/edit/<number>` or `/reservations/delete/<number>` answers 307 to it (it answered the action itself: 302 to the list, or for htmx 200 with an empty body). A script that posts to the numbered URL and does not follow a 307 no longer deletes.
- **The bulk forms** post `res_keys[]` (was `host_ids[]`). A post with `host_ids[]` and no `res_keys[]` answers "This page is from before the upgrade. Reload it and select again." and does nothing.
- **The list's markup:** a row is `<tr id="reservation-<subnet>-<type>-<hex>">` (was `reservation-<number>`).
- **REST:** every reservation of `GET /api/v1/reservations` has `key`; the reply of `POST /api/v1/reservations` has `key` beside `host_id`; the reply of `DELETE /api/v1/reservations/<host id>` has `key`. New: `DELETE /api/v1/reservations/<key>`, whose reply's `deleted` is the key (a string), whose 404 is "No reservation with key <key>." and whose audit detail ends `key=<key>`.
- **A reservation that is not by hardware address:** the audit rows `EDIT_RESERVATION` and `DELETE_RESERVATION` and the events `reservation.changed` and `reservation.deleted` carry an empty `MAC=` / `mac` for it (was its first six bytes).
- **Health:** new check id `reservation_notes`, "Reservation notes"; `db_kea` is `skip` with "no Kea database is configured ([kea_db] host is blank): Jen reads Kea itself" on an install with none (was `fail`, "unreachable — see server logs").
- **Leases read from Kea:** "N leases in Kea's database (the table lease4 in [kea_db]) have no hardware address, and Kea 3.0 and 3.2 stop when they are asked for such a lease. Jen did not ask Kea. Find them with: SELECT INET_NTOA(address) FROM lease4 WHERE hwaddr IS NULL" (with "1 lease ... has ... Find it").

### Registered, not fixed

The rows of the pass on 7.3.0-beta.2 that this release does not close are the queue of one later step: the card compares only the type of Kea's lease store, so a `[kea_db]` that names a MySQL database Kea does not use reads as agreement (BP3); what a request is told when no connection came free in 20 seconds, and that ten connections serve up to 64 threads (BP4); "Add the lease hook" with no SSH server says nothing and writes an audit row (BP5); delete stale on the Kea engine and an address leased again in the window (BP6); the order of equal keys (BP7); the places that do not show the store's sentence (BP8); the IPv6 reservation pages on an install with only `[kea6_db]` (BP9); a bulk release against a silent Kea (BP10); BP11 to BP17, BP19, BP20, BP22 to BP26, BP38, BP39. From 7.3.0-beta.2's own list: the alert loop with a missing lease hook; a pair of servers that share no lease store; BO13; `/leases?minutes=N`; the never-expiring lease on the database predicate; Jen's own pool's nesting; BO15, BO24, BO27.

New here: the Reservations list still shows the first six bytes of an identifier of any type as a MAC; a memfile Kea was not tested for a lease with no hardware address (Kea's lease file has no NULL, and Jen has no table to ask there); a note whose reservation's identifier is changed in Kea's database by something that is not Jen is not followed (the identifier repair is).

### Verified

Before filing, on the test machine (Ubuntu 24.04, Python 3.12, MariaDB), on the tree of this release: the whole unit suite, `9 failed, 21325 passed, 170 skipped`. Eight of the 9 are that machine's own and fail on every tree there (it is no CI runner: `test_install_database` 2, `test_jen_update_root` 4, `test_kea_helper_investigation` 1, `test_no_shipped_symlinks` 1). The ninth, `test_database.py::TestBundleDownloadsAreNoStore::test_no_plugin_backup_notice_with_no_plugins_installed`, failed once, while four runs shared the machine, and was not seen again: its file alone, `100 passed`, and the 76 files up to it in the suite's order, `3820 passed, 7 skipped`. The browser journeys as CI runs them, `647 passed, 9 skipped`, the screenshots `16 passed, 1 skipped`, and the tour of every page for every account `1 passed` (its first run was red: the tour had no sample key for the new URL, and was given one); the investigation model walk at 500 seeds, `1098 passed`, and the snapshot model walk at 500 seeds, `513 passed`; bandit against the baseline, no new finding. Under Python 3.10 (Ubuntu 22.04), the twenty-one files this release adds or changes: `1712 passed`. As a control, this release's tests against 7.3.0-beta.2's product: the new file cannot be imported there, and of six files that can, `74 failed, 880 passed`; and on that product a delete and an edit of a reservation by client identifier ask Kea for a reservation by hardware address made of its first six bytes, the edit stopping at the delete.

The first whole run found a fault of this release before it was filed: the list's statement for an install that reads leases from Kea itself did not name the identifier's type, so that list lost every note and every link. The record of Q265 caught it (15 of its answers differed). The statement names the type, a row that lacks one of the key's columns is now an error and not a row without a key, and three tests hold it.

Against a real kea-dhcp4 with nothing faked, 3.0.5 and 3.2.1, each with its leases in MySQL and one lease row with a NULL hardware address: the checked change is refused with the sentence above and writes nothing, the Leases page, the dashboard's numbers, Subnets, a release and the door's reads all say it, Kea's own log shows no lease command from Jen, and Kea is alive after all of them. On 3.0.5 also: with the row's hardware address empty and not NULL, and with no such row, the change is accepted and the leases are listed; with the row deleted by SQL the next read lists the leases with no restart of Jen. The control, 7.3.0-beta.2 on the same two Keas: the same click stops Kea (`status=6/ABRT`). That lane ran on the tree as it was before the fault above was fixed; the guard's own code did not change after it. The three Kea versions of the compatibility workflow run after the tag, as they always do.

## [7.3.0-beta.2] - 2026-12-02

**The second beta of 7.3.0: Jen runs against a Kea with no MySQL database for everything about leases. It reads Kea's leases from Kea itself, releases them there, is set up without a database, shows under Settings what Kea says about where it keeps its data and lets a superadmin change where leases are read; a released lease is deleted on every install; one fault that could stop 7.3.0-beta.1 answering is fixed; and the sign-in pages take Jen's new look.** Two steps (Q265, Q266). No migration, no helper build, no sudoers line. An install on Kea's MySQL database upgrades with nothing to do, and reads what it read.

**What an operator does or notices.**

1. **Releasing a lease deletes it.** Release and bulk release now delete the lease. Until this release they set the lease's row to state 1, which is Kea's "declined": Kea kept the address out of its pool until the old lease ran out, and Jen's Problems page listed it as an address a client had refused. This is a fix on every install.
2. **A release is refused for a client reserved by its client identifier**, as it already was for one reserved by its hardware address. Kea would give it the reserved address again.
3. **Settings, Kea has a new card, "Where Kea keeps its data"** (superadmin). It shows where Jen reads Kea's leases and reservations, what Kea itself says about its lease store and its hosts databases, the hook libraries this install needs, and Jen's last reading of the leases. On it a superadmin changes where leases are read, by a change Jen checks before it saves.
4. **Health has a new check, "Where Kea keeps its data".** On an install made on Kea's MySQL database it is green. It is a warning on an install whose Kea names no MySQL hosts database: reservations Kea keeps in its configuration file are not shown by Jen, in this release or any before it.
5. **The setup wizard connects without a Kea database.** The database fields of the Connect step are optional. A Kea that keeps its leases in a file or in PostgreSQL is connected with them empty.
6. **7.3.0-beta.1 could stop answering.** Fixed here; see "The fault in 7.3.0-beta.1" below. No stable release has it.
7. **The sign-in page, the MFA challenge and the forced password change page have Jen's new look**, and Settings, Appearance has a Login Page section. An install that has saved nothing shows the defaults.
8. **Use next free no longer offers an address Kea's own configuration reserves**, nor the address of a lease that never expires.
9. **A page that could not read Kea's leases says why.** "Kea's lease commands are not loaded on ..." and "Kea ... did not answer ..." are shown on the page where 7.3.0-beta.1 showed "Check server logs". The REST API answers 503 with the same sentence where it answered 500.
10. **Words a script may match changed.** They are listed under "Words a script may match" below.

### Leases from a Kea with no database (Q265, Q266)

Kea keeps its leases in a file (`memfile`, its default), in MySQL or in PostgreSQL. Through 7.2 Jen read them from MySQL only. 7.3.0-beta.1 put one door in front of Kea's database. This beta puts a second engine behind that door: Kea itself, asked through its lease commands hook (`libdhcp_lease_cmds.so`).

- **Every lease page answers from either engine.** The Leases page with its sorts, search, filters and paging, the dashboard, Subnets, the IP map, Devices, search, Investigate, Explain, the alert loop, the history snapshot, the daily summary, Prometheus and the REST lease routes. The two records written before the door was built (117 lease captures, 89 reservation captures) were run again with leases read from Kea: every answer equals the record, with four differences that have names: a lease that never expires is current when read from Kea and is not in Kea's database row; a lease with no hostname is an empty text, not NULL; rows equal in what a list is ordered by come in address order; names are compared without regard to case.
- **How Kea is asked.** One client's or one address's leases are asked for by key. Every list and count comes from one reading of all leases, kept for ten seconds, read in pages of 1,000. `lease4-get-all` is never sent: on real kea-dhcp4 3.0.5 and 3.2.1 a large page limit grew with its square and a limit of a million stopped a daemon answering, and Kea answers no DHCP packet while a lease command runs.
- **Lease writes.** One command changes Kea's leases, `lease4-del`, sent to the active server. "Delete stale" is one command for each lease, because Kea has no "all or none": if Kea stops answering part-way the leases already deleted stay deleted, the page says how many, and the audit row carries `Stopped=1`.
- **An install with no Kea database.** `[kea_db] host` blank. Everything in the list above works. Reservations are not read on such an install in this release: the Reservations pages and the REST reservation routes say so, with the reason, before they do anything, and every lease counts as not reserved. Reservations Kea keeps in its configuration file are the next beta's work, for every install.
- **The hook.** Where leases are read from Kea and the hook is not loaded, the Leases page, Health and the card each say which hook. The card shows the entry to add (`{"library": "libdhcp_lease_cmds.so"}`: a bare file name is enough, measured on kea-dhcp4 3.0.5) and names the package. On a server Jen reaches over SSH a button adds it as one change over the file path; Kea's own test of the file refuses a library that is not installed.
- **Changing where leases are read.** The card's "Check and save". For "Kea itself" Jen reads the leases from Kea once. For "Kea's database" it reads the lease table and asks Kea where its leases are, and saves nothing when Kea says they are not in MySQL. A check that fails changes nothing and says why. Jen never moves Kea's own data. Superadmin, with a password confirmed in the last ten minutes; one audit row.
- **A database named where there was none** (the wizard's Connect step, or Databases, Connections) is read for what Kea says it keeps there: its leases, its reservations, or both. An upgrade writes neither switch.
- **Kea's answer is a test, never the choice.** Which engine reads is a function of `jen.config` alone, as in beta.1: the same file gives the same pages with Kea down. Of Kea's `lease-database` and `hosts-database` sections Jen keeps the type and nothing else; they carry the database's password.

Not in this beta: reservations from Kea's configuration file or through Kea's API (7.3.0-beta.3); PostgreSQL named as supported, pairs of Kea servers that share no lease store, and exports without a database (7.3.0-beta.4); the plugins (7.3.0-beta.5). IPv6 needs Kea's MySQL database in 7.3.0.

### The fault in 7.3.0-beta.1 (BO1)

Five kinds of request (the dashboard's numbers, Subnets, a bulk release, Use next free, global search) held a connection of Kea's database and asked the same pool for a second one. The pool has ten. With `[server] threads` at 10 or more, ten such requests at one slow moment of Kea's database took every connection and each waited for one more, for ever: every page that reads Kea's database, the REST API and the alert loop stopped until Jen was restarted. The default of 8 threads does not reach it. It was measured by the executing pass on real Jen and MariaDB: ten bulk releases at once while a table was locked for four seconds, none answered, where 7.2.2 answered all.

- **A thread holds one connection of a Kea pool.** A second request for it on the same thread is handed the one it holds.
- **No wait for a connection lasts past 20 seconds**, on all three pools. It ends as an ordinary "could not load".
- **The whole test suite is held to it.** A test in which any thread takes a second connection of a Kea pool fails.

### What the notes of 7.3.0-beta.1 said that was not so

- "Kea's database is opened in one module." The export, the backup, the import and the migration of Kea's database open it on a connection of their own, and that connection still dialed the local machine for a blank host. It refuses a blank host now, with the same sentence, and the guard has a list for it.
- "The pages that need Kea's database say it is not configured." The sentence was in Jen's log; the pages said "Check server logs". They say it now (item 9 above).
- "The one ERROR line." A change of Kea's log output at INFO or DEBUG that is never proven leaves one `DHCP4_PARSER_FAIL` line in Kea's log for each try after the first: four, not one.
- `docs/upgrading.md` called v7.2.0 "the last stable release before this one". 7.2.1 and 7.2.2 came after it.
- The registry's KEASTORE-004 named the wrong sweep for the statements a caller runs on its own connection.

### The rest of the pass on 7.3.0-beta.1

- **Either `[kea_db]` switch at `no` refused both halves (BO6).** A page now needs only the half it reads.
- **A bulk release that failed part-way said "failed" with no audit row (BO14).** It says how many leases it released, and records them with `Stopped=1`.
- **A subnet missing from the counts is left out of five pages (BO25)**, where it was an error.
- **The guard over Kea's tables read more (BO4):** a direct driver connection, a table name in any text, the files under `tools/`.
- **gunicorn 27 logged `Control server error: [Errno 30] Read-only file system` at every start (BO28).** Jen starts it without that socket.

### The sign-in pages (Q265)

- **The new look.** Jen's new logo on a dark card over a waterfall of ones and zeros, a glow and a grid, on the sign-in page, the MFA challenge and the forced password change page. The waterfall stands still for a browser that asks for reduced motion.
- **Settings, Appearance, Login Page** (superadmin): three colors of the page, the waterfall's and the glow's color, the animation's opacity and three switches, with a live preview, Save Login Page and Reset to Defaults. Each save and each reset is one audit row. The nine values are rows of the `settings` table and are in every backup and export that includes Settings.
- **The button's text** is near-black or white, whichever reads better on the accent: 4.5 to 1 or better on any accent.
- **A logo uploaded under Branding is now shown on the sign-in pages too.**
- **Where no logo is uploaded**, the navigation bar, About, the error page and Appearance show Jen's new logo. The favicon, the phone icons and the README image are unchanged.
- **Changed on purpose:** the three pulsing dots above the logo on the sign-in page are gone; the MFA challenge and the forced password change page now have the waterfall and the glow; the text line "The Kea DHCP Management Console" is not drawn under Jen's own logo, which carries it.

### Words a script may match

- **Release, new audit detail and flash:** `Released=N Errors=N Stopped=1 by <user>`; "Released N leases, then the bulk release failed. Check server logs for details."; `DELETE_STALE_LEASES` with `Deleted N Stopped=1`.
- **New audit actions:** `SAVE_KEA_STORE` (`leases=database` or `leases=kea`), `ADD_KEA_HOOK`, `SAVE_LOGIN_LOOK`, `RESET_LOGIN_LOOK`. The wizard's `SETUP_WIZARD` connect row ends ` kea_db=yes` or ` kea_db=none`.
- **Reservations on an install that reads none:** "... Jen reads Kea's reservations from Kea's database only in this release." `GET /reservations/next-free` answers 503 with it as `message`.
- **Leases read from Kea:** "Kea's lease commands are not loaded on {server}: ...", "Kea ({server}) did not answer when Jen asked it for its leases: ...", "Kea ({server}) refused to delete a lease (lease4-del). ...", "Kea ({server}) stopped answering after N of its stale leases were deleted: ...".
- **The REST API:** 503 with the store's sentence where a read of Kea's leases or reservations could not be made and the store said why; 500 "Internal error. Check server logs for details." for anything else, as before.
- **The wizard:** "Kea's database host and username are required." is gone. New: "Enter the username for Kea's database, or leave its host empty to connect without a database."
- **Left out of the list in 7.3.0-beta.1:** the set-role refusal for a single sign-on account; the two endings of the Kea logging card's audit notes named there; the door's log sentence "No Kea database is configured ([kea_db] host is blank)", which begins with a capital where the driver's own begins without one.
- **The sign-in pages:** "The Kea DHCP Management Console" as a line of text is gone where Jen's own logo is shown.

### Dependencies

`cryptography` 51.0.0 was published on 2026-12-02 and is what a new install and an upgrade now get (`requirements.txt` holds floors). It refuses to read a certificate whose name is written as a NumericString that holds letters, or as an IA5String that holds a non-ASCII letter. Jen reads every certificate with that library, so a CA made by hand with such a name is now "not a certificate" to Jen where OpenSSL 3 still accepts the first kind. Jen's own CA is never written so. Forty-one such certificates are now fixed test vectors, so the comparison of Jen with OpenSSL no longer depends on the library being willing to build them.

### Registered, not fixed

- **A missing lease commands hook and the alert loop.** On an install that reads leases from Kea whose hook is not loaded, the loop logs one error a cycle and runs none of the conditions after its lease block. Health and the Leases page say which hook.
- **A pair of Kea servers that share no lease store:** a release reaches the active server only (7.3.0-beta.4).
- **On MySQL a release deletes the row by SQL**, as Delete stale always has, and does not send `lease4-del`: Kea's own per-subnet lease counter is not lowered until Kea recounts.
- **Five reservation readers without the hardware-address rule (BO13):** with the reservation half.
- **`/leases?minutes=N` still shows no lease**, on both engines. **A lease that never expires** is still not counted as current when read from Kea's database.
- **Jen's own pool:** a nested use is still a second connection; the wait limit ends a wait there.
- **Nits (BO15, BO24, BO27):** the formula guard's leaders; `_` in the audit search; the audit export is a GET that writes an audit row.
- **System scenario 15** was stale since 7.2.1 (it expected a put-back that the stable release had already decided differently); it is corrected here, test only.

### Verified

Before filing, on the test machine (Ubuntu 24.04, Python 3.12, MariaDB), on the tree of this release: the whole unit suite, `8 failed, 21221 passed, 170 skipped` - the 8 are that machine's own and fail on every tree there (it is no CI runner: `test_install_database` 2, `test_jen_update_root` 4, `test_kea_helper_investigation` 1, `test_no_shipped_symlinks` 1); the browser journeys as CI runs them, `644 passed, 9 skipped` (the first run had one red, the page-height ceiling of Settings, Kea, which this card moves: measured, 3001 px, and the ceiling set from it), the screenshots `16 passed, 1 skipped` and the tour of every page for every account `1 passed`; the investigation model walk at 500 seeds, `1098 passed`, and the snapshot model walk at 500 seeds, `513 passed`; bandit against the baseline, no new finding. Under Python 3.10 (Ubuntu 22.04), the thirty files this release adds or changes: `3207 passed, 2 skipped` and one red, `test_health_center.py::TestPacketHealthCheck::test_fail_when_drops_high`, which fails the same way on 7.3.0-beta.1's product when a lease test runs before it (it depends on the order of the files; in the suite's own order it passes) and is registered, not changed here. As a control, this release's tests against 7.3.0-beta.1's product: `71 failed, 820 passed, 7 errors`, and the file of the store's tests cannot be imported there.

Against a real kea-dhcp4 3.0.5 with nothing faked: with Kea's leases in MySQL, `38 passed` (a release answers `0` and "IPv4 lease deleted." once and `3` the second time; a lease whose row was deleted is not found by `lease4-get`; a hook named by its bare file name passes `config-test`, a library that is not there does not); with Kea's leases in its own file and no database at all, `14 passed` with the lease hook loaded and, without it, the 2 tests that say what Jen shows then. The three Kea versions of the compatibility workflow run after the tag, as they always do.

## [7.3.0-beta.1] - 2026-12-01

**The first beta of 7.3.0: every read and write of Kea's leases and reservations now goes through one door in Jen's code, with every answer what it was; the Kea logging card proves a change by either of the lines it can ask for and says what it read; a client's reservation is one by hardware address; and the Users list, the audit log and Add Reservation each gain one thing.** Ten steps (Q254 to Q263). One migration (41, one nullable column, no row touched), no helper build, no sudoers line, nothing for an operator to do.

**What an operator does or notices.**

1. **The Users list shows each account's last sign-in.** A new column, **Last sign-in**, after Timeout. It shows a dash until the account next signs in: nothing is filled in from the audit log.
2. **The audit log exports as CSV.** Settings → Logs has **Export CSV** beside the filters. It downloads the events the search and the filters match, newest first, 100,000 at most.
3. **Add Reservation offers the next free address.** With a subnet chosen, **Use next free** fills in the lowest free address of that subnet's pools. Nothing is reserved until the form is saved.
4. **A change of where Kea writes its log is no longer put back because of a logger entry.** Jen asks Kea for every line the severity allows and takes either one. A server whose configuration has an entry named `commands` or `dhcp4`, or an entry that diverts nothing, keeps a working change.
5. **The Kea logging card says what Jen read.** A daemon that is stopped behind a Control Agent is told as not answering. A file that was never created and a file that could not be read each have a sentence of their own.
6. **"Reserved" means reserved by hardware address.** On Leases, Devices and the dashboard a client is marked Reserved only for a reservation made by its hardware address. A restricted account counts a reservation only in a subnet of its own that Jen's `[subnets]` names.
7. **A release of one lease refuses a client with a reservation**, as the bulk release already did: Kea would give it the reserved address again.
8. **A blank `[kea_db] host` means "no Kea database".** Jen no longer dials its own machine for it. See "The door" below for the one setup this can touch.
9. **Words a script may match changed.** They are listed under "Words a script may match" below.
10. **About reads a numbered list as a list**, and leaves out a lead-in that is only tracking codes and a paragraph about tests.

### The door to what Kea keeps (Q259 to Q263)

7.3.0 is the release that lets Jen run against a Kea with no MySQL database. This beta does the first half of that work and changes no answer: it puts one door, `jen/services/kea_store/`, in front of Kea's database, with today's SQL as its first engine.

- **Every statement moved, none rewritten.** The statements over Kea's tables were spread over the routes and services that ran them. They are now in one module, `jen/services/kea_store/sql_engine.py`, each with its text unchanged: the guard counts 90 there and 23 left outside in 10 files. The reservation half was cut out of its modules by position, by a script, and never retyped.
- **Two records hold the answers.** Before any statement moved, a record was written from the unmoved code: 65 captures of the lease readers and 50 of the reservation readers and writers, each asked as an account with every subnet and as one with a single subnet, each write recorded as the answer, the commands Kea was sent and the rows afterward. Both records pass unchanged on the moved code, on MariaDB 10.11 and on MySQL 8.
- **A lease read names its scope.** A function of the door that reads leases takes the caller's subnets as a value and applies them itself; a statement with no subnet in it answers for every subnet and takes only that. The reservation statements and the alert loop's reads keep the restriction their callers always wrote, and the registry says so (KEASTORE-004).
- **The guard is whole-tree.** A test reads every Python file under `jen/` and `plugins/`. Kea's database is opened in one module. What is still outside the door is on a reviewed list with a reason beside each entry: the conditions two pages hand to the door, the pool-use statement, the identifier repair, and the bundled plugins. A number on that list only goes down. Registry: KEASTORE-001, KEASTORE-002, KEASTORE-004, KEASTORE-006.
- **A blank `[kea_db] host`.** PyMySQL reads a blank host as `localhost`, so every release so far dialed Jen's own machine when the host was blank. `install.sh` writes a blank host until `/setup` connects a database, so blank has always meant "none", and it now is: the pages that need Kea's database say it is not configured, with the same kind of error a failed connection gives. One setup can notice: a `jen.config` edited by hand to a blank host, with Kea's database on Jen's own machine. Write `host = localhost` there.
- **A bulk release commits each lease as it is released.** Before, it committed once after the last one. The answers are the same. Only a database failure half-way differs: the releases already made stay made, where they were all lost.
- **Reading leases or reservations from Kea itself is not in this beta.** The door refuses it with "not in this release".

Two flaws were found by the records and are recorded, not fixed here: the Leases page's "last N minutes" filter shows no lease, and a lease that never expires is not counted as current.

### The Kea logging card (BN2, BN3, BN4, BN6 to BN10, BN13, BN14)

7.2.2 chose which line to ask Kea for by matching two logger names in the configuration. The executing pass on 7.2.2 measured two ordinary setups in which that match was wrong and a working change was put back.

- **Short names (BN2).** Kea also honors `commands` and `dhcp4` as logger names. Jen's match missed them.
- **An entry that diverts nothing (BN3).** An entry with no outputs at the main logger's severity changes nothing, and Jen took it as diverting.

Jen now holds no Kea logger name. At INFO and DEBUG it asks for the unknown command's line, and from the second try on also for the configuration test's line; at WARN and ERROR it asks for the configuration test's line; either one in the file is the proof. A server whose first read finds the line is proven as before. A server at INFO or DEBUG whose first read does not find it may now show the one ERROR line `DHCP4_PARSER_FAIL ... jen-log-proof-...` in Kea's log.

When no asked line arrives and the configuration has logger entries besides `kea-dhcp4`, the change is judged as it is at FATAL and NONE: a file Kea created proves it, a change that takes no output away from a file the logger already named stands and says it was not checked, and a file that was already there is put back.

What the card says now follows what Jen read:

- **A Control Agent's own answer is not the daemon's (BN6).** A Control Agent that cannot reach a stopped kea-dhcp4 answers for itself. That counted as an answer, and the card pointed at file permissions. An answer now counts only when it carries the value Jen sent.
- **What the reads returned (BN10).** Every read failed: "could not read that file over SSH on any of 5 tries", with the last failure. Every read found no file: "the file was not there on any of 5 reads: kea-dhcp4 did not create it". The 7.2.2 sentence, "did not find that line in the last 1000 lines", is said only when a read returned a file.
- **The "not checked" line (BN8)** says so when the read just made did not find the file or failed.
- **A put-back that wrote nothing (BN9)** has an audit row of its own, and a failed put-back with no lines ends as a sentence (BN13).

**Left open by decision (BN1).** A logger entry that sends an asked line to the journal, and a program on the Kea host that copies that line into the file in Kea's own pattern, prove the file alone while Kea's main logger writes nowhere. INV-017 states the case. Jen does not defend against a program on the Kea host that reads the journal.

### Whose reservation a client's is (BL5, BL7, BL8, BL17 to BL20)

Three definitions, each with a whole-tree guard, settled before their SQL moved behind the door.

- **A reservation of a client is one by hardware address (BL8).** The Reserved mark, the reserved count, the filter and the release control on Leases, Devices and the dashboard's Top devices matched any reservation whose identifier bytes equaled the client's hardware address. A client-id, circuit-id, flex-id or DUID reservation with those bytes marked another client Reserved and blocked its release. Only identifier type 0 counts now, which is what Investigate and the stale-reservation alert already read. The reservation import's duplicate check asks the same.
- **Which subnets a restricted account counts a reservation in (BL5).** A subnet of its own list that Jen's `[subnets]` names, and Kea's global reservations. Before, the stored list alone decided, so a reservation in a subnet the list holds and the map does not name was marked Reserved and opened an empty Reservations list. In that one configuration a Reserved mark goes away, and with it the refusal to release that lease.
- **A hostname's clients are found among IPv4 reservations (BL7).** An IPv6 reservation with the same hostname is no second client on Investigate, for any account.

With them:

- **A single release refuses a reserved client (BL20).** A hand-made request to `POST /leases/release` released such a lease; the row's menu never offered it. It is refused with a warning and no audit row.
- **The role-only route refuses a single sign-on account (BL19).** `POST /users/set-role/<id>` changed a role the identity provider writes again at the next sign-in. Edit User's audit text for such an account says that role and subnets were not changed.
- **The stale-reservation alert names the client's first reservation**, the one the Devices list shows, every time.
- **The Problems sweep (BL17, BL18).** The card's read of the log after a change waits for a running sweep, so Health's row is not left saying the log is missing. The first sweep after a start may fire up to 240 seconds late and still run; it was skipped for five minutes when it woke a second late.

### Last sign-in, the audit log's export, Use next free, About (R60, R34, BN12)

- **Last sign-in.** Migration 41 adds `users.last_login_at`. It is written when an account completes a sign-in: the password alone (a trusted device too), the second factor, or single sign-on. A password given without its second factor records nothing, and an API key's request is no sign-in. A database that refuses the write is logged and the sign-in goes on.
- **Export CSV.** `GET /settings/logs/export`, for the accounts that may open the page (a superadmin, or an admin with every subnet), with the page's own filters. The file is `jen-audit-log.csv` with the columns `timestamp_utc`, `user`, `action`, `entity`, `details`, `ip`. A cell that would open as a formula starts with a single quote. Each export is an audit event, `EXPORT_AUDIT_LOG`, with the row count and the filters.
- **Use next free.** `GET /reservations/next-free?subnet_id=N`, for an admin, for a subnet of the caller's own. Free is: inside a pool of the subnet in Kea's running configuration, not the network or broadcast address, no lease that has not expired whatever its state, and the address of no reservation of any kind in any subnet. A subnet that keeps reservations outside its pools gets no suggestion, and a sentence says why.
- **IPAM Lite's own next free differs, by design.** The plugin suggests the first address outside every pool, from its own records; Jen's button suggests one inside a pool. Neither was changed to match.
- **About.** A numbered list in a change log entry is drawn as a list. A bold lead-in that is tracking codes and nothing else is left out, as is a paragraph that begins with the word Tests in bold.

### Words a script may match

- **Audit notes of `KEA_LOG_OUTPUT`:** "(not checked: other logger entries)" and "(proven by the file Kea created: other logger entries)" replace the two notes that ended "a logger entry of its own". New row: "... was accepted by Kea and not proven; the previous logging was already in place, so nothing was put back".
- **Sentences of the Kea logging card that are gone:** "The loggers kea-dhcp4.commands and kea-dhcp4.dhcp4 each have an entry of their own in its configuration" and "... the logger kea-dhcp4.dhcp4 has an entry of its own in its configuration". New: "Its configuration has logger entries besides kea-dhcp4, and no line Jen asked for was found in the last 1000 lines of the file", and the two sentences of BN10 above.
- **`EDIT_USER` for a single sign-on account:** "timeout=N (single sign-on: role and subnets are the identity provider's, not changed)".
- **New audit action:** `EXPORT_AUDIT_LOG`.
- **A refused single release:** "The client that holds {ip} has a reservation, so its lease was not released: Kea would give it the reserved address again."
- **A blank Kea database host:** "no Kea database is configured ([kea_db] host is blank)".

### Dependencies

`requirements.txt` raises three floors Dependabot asked for: gunicorn 27.0.1, paramiko 5.1.0, PyMySQL 1.2.4. `install.sh` and the in-app updater install them as part of the upgrade.

**Tests.** New: `tests/test_q255.py` (79), `tests/test_q256.py` (16), `tests/test_q257.py` (52), `tests/test_q258.py` (80, with three browser journeys and five migration tests), `tests/test_q259.py` (123, the lease record), `tests/test_q263.py` (91, the reservation record), `tests/test_kea_store.py` (377, the door and its whole-tree guard), and two compatibility rows for the Kea facts the log proof rests on, green on Kea 3.0.5, 3.2.1 and 3.3.3. The twelve test files that called a slow runner a Kea timeout now set the wait in one place.

**Registered, not in this release.** The Leases page's "last N minutes" filter shows no lease. A lease that never expires is not counted as current. BN1, above. A single-object route still answers from an account's stored subnet list where every list is cut to the map (behind BL5). A backfill, a sort or a filter for Last sign-in, and an export above 100,000 rows. Not run by anyone: "Use next free" against a real Kea, a Control Agent with a stopped daemon, single sign-on through a real identity provider.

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

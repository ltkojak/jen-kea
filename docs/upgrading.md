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

## 7.4.0-beta.1: IPv6 leases and reservations wherever kea-dhcp6 keeps them

One step (7.4.0-beta.1). It adds migration 44 (automatic: one column of Jen's own database two characters wider), no helper build and no sudoers line, and it ships no plugin update. There is nothing you must do. What to check, and what you may notice:

**If kea-dhcp6 and kea-dhcp4 keep their data in different places, check `[kea6_db]` in `jen.config`.** Jen decides where to read IPv6 from that section alone. A `[kea6_db]` with a `host` line of its own is read as kea-dhcp6's MySQL database (leases and reservations) unless it says `leases = no` or `reservations = no`. A `[kea6_db]` with no `host` line is `[kea_db]`, and follows `[kea_db] leases` and `[kea_db] reservations`. So: a kea-dhcp6 on a lease file beside a kea-dhcp4 on MySQL needs `leases = no` under `[kea6_db]` (and `reservations = no` if kea-dhcp6 has no hosts database Jen can read), or the IPv6 lists show that database's empty tables. Every other arrangement needs nothing.

**An install with `[kea_db] reservations = no` and no `host` line in `[kea6_db]`.** If kea-dhcp4 keeps its reservations in its configuration file (`[kea_db] reservations = no`) and `[kea6_db]` has no `host` line, `[kea6_db]` is `[kea_db]` and says no too, so Jen asks kea-dhcp6 itself for IPv6 reservations. 7.3.2 read them from the tables of the database. That needs the `host_cmds` hook library in kea-dhcp6's configuration when kea-dhcp6 keeps reservations in a hosts database; without it the IPv6 Reservations page says Not read. and names the hook. Reservations in kea-dhcp6's own configuration file are read either way. To keep reading the tables, write `reservations = yes` under `[kea6_db]` or give `[kea6_db]` a `host` line of its own; to keep asking kea-dhcp6, load `libdhcp_host_cmds.so` in its configuration.

**An install with no MySQL database of Kea's now has IPv6.** Leases need the `lease_cmds` hook library in kea-dhcp6's configuration, and reservations in a hosts database need `host_cmds`; each daemon loads its own. The pages say which is missing. Reservations in kea-dhcp6's configuration file need neither to be read; changing them needs an SSH host for the Kea server and restarts kea-dhcp6.

**The IPv6 pages say "Not read." where they said nothing or "0".** A kea-dhcp6 that is stopped or unreachable shows as "Not read." with the reason on the lists, the cards and the Investigation page. There is no Health row for it yet.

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

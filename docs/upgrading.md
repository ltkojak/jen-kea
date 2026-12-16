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

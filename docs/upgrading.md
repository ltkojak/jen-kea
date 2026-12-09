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

## 7.3.1: no redirect is followed to Kea or to a DDNS provider, and a stopped Kea refuses the reservation exports

One step (7.3.1). It adds no migration, no helper build and no sudoers line, and it ships no plugin update. What you may notice:

**If the address you saved for Kea answers with a redirect, save the address it redirects to.** Kea never answers its own API with a redirect, so this is a reverse proxy in front of it, most often one that sends `http://` on to `https://`. Until you do, every page that asks Kea says "Kea's address answered with a redirect (HTTP 307). Jen does not follow one ...", and Health shows the server as not answering. Settings → Kea, the server's API address.

**The same for the DDNS page's lookup.** With Technitium, Pi-hole or AdGuard Home as the provider, an address that answers with a redirect gives "Lookup failed: the DNS server answered with a redirect ...". Settings → Kea → DDNS, the provider's address.

**With Kea stopped, the reservation CSV exports and DDNS Reconcile are refused** ("Kea ... did not answer ...") on every install that reads reservations from Kea's database, and the plugins that read reservations (DNS sync, IPAM, Network Discovery, Watchdog, Wake-on-LAN) get an error for that run. Until now an install with no reservation in Kea's configuration file went on. Start Kea and they answer again.

**If a script reads Jen's output:** a Kea command that met a redirect answers `"result": 1` with `"transport": "error"` and the sentence above as `text`; the lookup's sentence begins "Lookup failed: the DNS server answered with a redirect".

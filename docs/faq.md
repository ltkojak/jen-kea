# Jen — Frequently Asked Questions

---

## General

### What is Jen?

Jen is a web-based management interface for ISC Kea DHCP Server. It gives you a browser-based UI to manage leases, reservations, subnets, and DHCP settings — similar to the Windows DHCP Server management console, but for Kea.

### Why was Jen built instead of using Stork?

ISC Stork is ISC's own graphical tool for Kea and BIND 9: a Stork server plus an agent on every managed machine, with its own PostgreSQL database. Jen was built for an operator who wants a single process that connects out to Kea, and around day-to-day tasks such as one-click lease conversion and CSV export. The two are compared point by point, with ISC's pages cited, in [`about.md`](about.md#jen-compared-to-isc-stork).

### Does Jen replace Kea?

No. Jen is a management interface — Kea still does all the actual DHCP work. Jen talks to Kea through its REST API and, when Kea keeps its data in MySQL or MariaDB and Jen has an account on it, that database.

### What version of Kea does Jen support?

Kea 3.0 or later. Kea may keep its leases in a lease file, MySQL or MariaDB, or PostgreSQL, and its reservations in its configuration file or a hosts database; Jen reads Kea's MySQL tables when it has an account on them and asks Kea itself otherwise. Kea's MySQL schema has changed between versions — if you upgrade Kea, check the Jen troubleshooting guide if you encounter errors.

### Does Jen work on mobile?

Yes. The UI is responsive and works on phones and tablets. Dark mode is the default which works well on mobile screens.

---

## Installation

### Do I need to install Jen on the same server as Kea?

No. Jen is designed to run on a separate server. It connects to Kea's REST API (and, if you give it one, Kea's MySQL database) over the network. In a typical setup Kea runs on one server and Jen runs on another.

### Can I run Jen on the same server as Kea?

Yes, though it's not recommended. The benefit of separation is that if Kea crashes or needs maintenance, Jen is unaffected and you can still see what's happening.

### What ports does Jen use?

By default: HTTP on 5050 (redirects to HTTPS when a certificate is installed) and HTTPS on 8443. Both are configurable in `jen.config`.

### Why does Jen need its own MySQL database?

Jen stores things that Kea doesn't know about — user accounts, per-reservation notes, audit log entries, settings like Telegram credentials and session timeouts. Rather than add these to the Kea database (which could cause issues with Kea upgrades), Jen has its own separate database.

### Can I use the same MySQL server for both Kea and Jen databases?

Yes. They just need to be separate databases (`kea` and `jen`) with separate users.

---

## Leases and Reservations

### What's the difference between a dynamic lease and a reservation?

A **dynamic lease** is temporary — the device requested an IP from the pool and Kea assigned one. When the lease expires the IP goes back into the pool. The device might get a different IP next time.

A **reservation** (also called a static reservation or host reservation) permanently associates a specific IP with a specific MAC address. The device always gets the same IP regardless of lease expiry.

### Why do some devices show as dynamic even though they always get the same IP?

If a device consistently gets the same IP from the dynamic pool it's because Kea tends to offer the same IP to a device it has seen before — but this is not guaranteed. To ensure a device always gets the same IP, create a reservation.

### Can I reserve an IP outside the dynamic pool range?

Yes. Reservations can use any IP within the subnet, even IPs outside the dynamic pool range. This is common for servers and network devices that need predictable addresses.

### What happens when I release a lease?

The lease is immediately removed from Kea's database. The device will send a DHCP Discover the next time it needs network access and receive a new lease — possibly the same IP, possibly a different one depending on what's available.

### Why can't I change the IP or MAC on an existing reservation?

Kea stores reservations keyed by MAC address. Changing the MAC is effectively a different reservation entirely. The correct approach is to delete the old reservation and create a new one with the updated details. Jen enforces this to avoid accidental errors.

### What does DNS Override do on a reservation?

It sends a custom DNS server list to that specific device instead of the subnet's default DNS servers. Useful if certain devices should use different DNS (e.g., a device that should bypass your Pi-hole, or one that needs to use public DNS like Quad9).

---

## Subnets

### Why can't I edit subnets without SSH?

Kea's subnet configuration lives in `kea-dhcp4.conf` on the Kea server. Unlike reservations (which Jen changes through Kea's host commands or, for ones in the configuration file, as a change to Kea's whole configuration), subnet settings like pool ranges and lease times are only in the config file. Editing them requires writing to that file and restarting Kea — which requires SSH access to the server.

### Will there be DHCP downtime when I edit a subnet?

Yes, briefly. Kea must restart to apply config file changes. The restart typically takes 2-3 seconds. Devices with existing leases are unaffected — they keep their current lease until it expires. New DHCP requests during the restart window may be delayed slightly.

### What happens if I make an invalid subnet edit?

Jen validates the new configuration with `kea-dhcp4 -t` before applying it. If validation fails, your previous configuration is automatically restored from a backup and Kea is not restarted. You'll see an error message explaining what went wrong.

### What are T1 and T2 timers?

**T1 (Renew Timer)** — when a device first tries to renew its lease directly with the server that gave it. Typically 50% of the valid lifetime.

**T2 (Rebind Timer)** — if renewal at T1 fails, at T2 the device starts broadcasting to any available DHCP server. Typically 87.5% of the valid lifetime.

If T1 and T2 are not set, devices calculate them from the valid lifetime automatically.

---

## Alerts

### Why am I not receiving new lease alerts even though Telegram is configured?

The new lease alert works by polling the database every 30 seconds for leases that didn't exist in the previous poll. Make sure:

1. "New device lease" is checked and saved in Settings → Alerts & Integrations
2. "Enable Telegram alerts" is checked
3. The Jen service has been restarted since you saved (the polling thread starts at launch)

Also note that **reserved** devices don't trigger new lease alerts — only dynamic leases do.

### Can I get alerted for every DHCP renewal, not just new leases?

No — that would be extremely noisy. Renewals happen constantly as devices maintain their leases. The new lease alert only fires when a device gets a lease it didn't have in the previous 30-second check interval.

### What does the utilization alert threshold mean exactly?

It compares the number of active dynamic leases against the pool size (number of IPs in the address pool range). If 80 IPs are in the pool and 68 devices have dynamic leases, that's 85% — above the default 80% threshold, triggering an alert.

---

## Security

### Is HTTP safe to use internally?

Your username and password are sent in plaintext over HTTP. On an internal network where you trust all devices, the practical risk is low — but it's better practice to use HTTPS, especially if you have IoT devices or untrusted devices on the same network segments.

### How does rate limiting work?

After a configurable number of failed login attempts within the lockout window, further attempts from the same IP or username (or both) are blocked for the lockout duration. The window is rolling — only attempts within the last N minutes count, so old attempts don't accumulate indefinitely.

### Where are user passwords stored?

As SHA-256 hashes in the Jen MySQL database. Plain text passwords are never stored.

### Can Jen access other parts of my network?

Jen only communicates with: your Kea server (API port and MySQL port), your Telegram bot API (outbound HTTPS to api.telegram.org), and your Technitium DNS server if configured. It does not make any other outbound connections.

---

## Maintenance

### How do I back up Jen?

The important things to back up are:
- `/etc/jen/jen.config` — your configuration and credentials
- `/etc/jen/ssl/` — your SSL certificates
- `/etc/jen/ssh/` — your SSH keys
- The `jen` MySQL database — contains users, audit log, notes, settings

The application files in `/opt/jen/` don't need backing up — they're reinstalled from the tarball during upgrades.

### How often does the ZeroSSL certificate need renewing?

Every 90 days. Jen's Settings page shows the expiry date. When it's time to renew, issue a new certificate from ZeroSSL and upload it through Settings → Replace Certificate. No command line work required.

### Does Jen store any data about my network that I should be aware of?

Jen stores: user accounts and password hashes, per-reservation notes you've added, the audit log of all changes, Telegram credentials, and session/rate limiting settings. All of this is in the `jen` MySQL database. Jen does not cache or store lease or reservation data — it reads that live from Kea's database on every page load.

---

## Device Fingerprinting

### How does Jen identify device manufacturers?

Jen uses OUI (Organizationally Unique Identifier) lookup. The first 3 bytes of every MAC address are assigned to a manufacturer by the IEEE. Jen maintains a database of 800+ OUI prefixes mapped to manufacturer names and device types. Identification runs automatically in the background every 30 seconds.

### Why doesn't Jen recognize my iPhone?

iOS 14 and later use randomized (private) MAC addresses by default for privacy. The OUI of a randomized MAC doesn't belong to Apple — it's locally generated. Jen falls back to hostname pattern matching: if the hostname contains `iphone`, `ipad`, or `ipod`, it will be identified as Apple regardless of the MAC.

To get consistent identification with the real OUI, you can disable Private Wi-Fi Address for your home network on iOS: **Settings → Wi-Fi → your network → Private Wi-Fi Address → Off**.

### Can I override what Jen thinks a device is?

Yes. Click the **✏** edit button on any device in the Device Inventory and choose a device type from the dropdown. The auto-detection loop will not overwrite manual overrides. Set back to "Auto-detect" to re-enable automatic identification.

### A manufacturer is missing from the database. Can I add it?

Yes — two ways:

1. **Custom icon**: Go to Settings → Appearance → Brand Icons and upload an SVG with the appropriate manufacturer name. This adds the icon but doesn't add OUI entries.
2. **Report it**: Open an issue on GitHub with the OUI prefix (`xx:xx:xx`) and manufacturer name and it will be added to the next release's database.

---

## REST API

### Does Jen have an API?

Yes. Jen provides a REST API at `/api/v1/`, read-only unless a key is given write access, for IPv4 and (while IPv6 is on) IPv6. Go to **Settings → Access & Security → API Docs** for full documentation.

### What can the API be used for?

Common uses:
- **Home Assistant presence detection** — poll `/api/v1/devices/{mac}` to check if a device is online
- **Zabbix monitoring** — poll `/api/v1/subnets` for subnet utilization metrics
- **Custom scripts** — query leases, devices, and reservations programmatically

### Is the API read-only?

Yes. All API keys are read-only — they cannot modify reservations, leases, or any settings. This is by design.

### How do I create an API key?

Go to **Settings → Access & Security → API Keys**, click **Generate Key**, give it a name. The key is shown once — copy it immediately.

---

## MFA

### What MFA methods does Jen support?

TOTP (Time-based One-Time Password) — compatible with Google Authenticator, Authy, 1Password, Microsoft Authenticator, and any other standard TOTP app.

### What if I lose access to my authenticator app?

Use one of your backup codes. Each code works once. After using one, generate a fresh set from Profile → Security. If you lose both your authenticator and your backup codes, an admin can reset your MFA from Settings → Access & Security → Users.

### Can MFA be required for all users?

Yes. Go to **Settings → System → MFA Policy** and set it to "Required for All". Users without MFA enrolled will be forced to enroll on their next login.

---

## Mobile

### Does Jen work on iPhone and iPad?
Yes. On iPhone the navigation becomes a bottom tab bar with a More sheet, and tables reflow into compact rows or per-row cards. On iPad the full desktop layout is shown with some secondary columns hidden on narrower screens.

### Everything requires two taps on my iPhone
This was a bug in versions before 2.5.7 caused by iOS's 300ms tap delay. Upgrade to v2.5.7 or later — all interactive elements now respond on the first tap.

---

## High Availability

### Does Jen support Kea HA?
Yes, as of v2.5.0. Add your standby server and set HA mode in **Settings → Kea → Kea servers & high availability**. Jen automatically routes config and subnet editing commands to the active node.

### What HA modes does Jen support?
Hot-standby, load-balancing, and passive-backup — matching Kea's supported HA modes.

### How does Jen know which node is active?
Jen queries `ha-heartbeat` on all configured servers every 10 seconds (cached) and selects the primary node in a state that serves (`hot-standby`, `load-balancing`, `partner-down` and the like), else any server in one of those states, before one that is `waiting`, `syncing` or `ready`. Falls back to the first reachable server if no active node is identified.

### Will Jen alert me on a failover?
Yes — enable the **HA failover / state change** alert type on any alert channel. Jen fires this alert any time a server's HA state changes.

### I added a second server but forgot to set HA mode — what happens?
Jen will show a warning on the Servers page. It reads the configuration from one server (the first, unless the servers run HA) and writes a change to every server it can write. Set HA mode in **Settings → Kea → Kea servers & high availability** to enable automatic active node routing.

---

## DDNS Providers

### Which DNS providers does Jen support?
Technitium DNS, Pi-hole (v5 and v6), AdGuard Home, and any DNS server reachable via SSH (Bind9, Unbound, etc.). Jen only looks names up there - D2 or a hook script on the Kea host writes them. Configure in **Settings → Kea → DDNS → DNS provider (lookups)**.

### I don't use Technitium — can I still use the DDNS log viewer?
Yes. Set the DNS provider to **DNS via SSH** or **None** — the log viewer works regardless of DNS provider since it just reads the Kea DDNS log file over SSH.

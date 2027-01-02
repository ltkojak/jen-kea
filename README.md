<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="static/icons/jen-logo-transparent.svg">
    <img src="docs/images/jen-logo.png" alt="Jen" width="320">
  </picture>
</div>

# Jen — Kea DHCP Management Console

**Jen manages [ISC Kea DHCP Server](https://www.isc.org/kea/) from any browser — a self-hosted console built for a homelab to a small business, one to a handful of Kea servers.** Edit subnets and reservations, see why a client got the address it got, and recover from a bad config change, without touching a terminal on the Kea box itself. ([What Jen is, in detail →](docs/about.md))

[![Latest stable release](https://img.shields.io/github/v/release/ltkojak/jen-kea?label=Stable&sort=semver&style=flat)](https://github.com/ltkojak/jen-kea/releases/latest)
[![Latest beta](https://img.shields.io/github/v/release/ltkojak/jen-kea?include_prereleases&sort=semver&label=Beta&style=flat&color=orange)](https://github.com/ltkojak/jen-kea/releases)
[![Kea compatibility](https://github.com/ltkojak/jen-kea/actions/workflows/kea-compat.yml/badge.svg)](https://github.com/ltkojak/jen-kea/actions/workflows/kea-compat.yml)
[![Python](https://img.shields.io/badge/Python-3.10+-blue?style=flat)](https://python.org)
[![Flask](https://img.shields.io/badge/Flask-3.1+-green?style=flat)](https://flask.palletsprojects.com)
[![License](https://img.shields.io/badge/License-GPL_v3-blue?style=flat)](LICENSE)

---

## Why Jen

Every row that names a client, such as a lease, a reservation, a device or an alert, opens one [Investigation page](docs/user-guide.md) for that client, with seven tabs (Overview, Explain, Trace, Timeline, DNS, Config and Changes) that all read the same resolved identity. Explain works out the decision Kea makes for that client from Kea's own configuration, the lease and Kea's own log, labels every input with where it came from, and says "undecided" where an input is missing instead of guessing. A timeline per client and an IP map show what happened to an address and where the rest of them are. A fingerprint database of 1,345 manufacturer prefixes turns a bare MAC address into a printer, a phone or a smart TV. Jen's own test suite runs more than 13,000 tests against MariaDB and MySQL on every push, and a weekly run drives it against real Kea 3.0, 3.2 and 3.3 daemons.

![Investigating a client: one page for its lease, reservation, device, last alert and every diagnostic](docs/images/investigate-client.png)

*One page for one client — its lease, reservation and device, the last alert about it, and Explain, Trace, Timeline, DNS, Config and the config changes that touched it, reachable from every row that names a client and from the search box.*

![Explain for one client: the subnet, the reservation check, each client class with its result, and where every input came from](docs/images/explain.png)

*Explain for the same client — the decision Kea makes, step by step, with the class that matched and the source of every input.*

---

## Get started

### Try it in ten minutes

Docker, bundled database, nothing else to stand up first:

```bash
git clone https://github.com/ltkojak/jen-kea.git && cd jen-kea
cp .env.example .env   # set MYSQL_ROOT_PASSWORD, JEN_MYSQL_PASSWORD, JEN_INITIAL_ADMIN_PASSWORD — leave the Kea section blank to connect it later from /setup
docker compose -f docker-compose.mysql.yml up -d
```

Open `http://localhost:5050`, log in as `admin`, and `/setup` walks you through connecting a Kea server — or skip it and connect one later from Settings.

### Install natively

For a bare-metal or VM install, onto an existing Ubuntu 22.04, 24.04 or 26.04 box:

```bash
tar xzf jen-vX.Y.Z.tar.gz   # the latest release, see the badge above
cd jen
sudo ./install.sh
```

The installer asks for exactly three things — Jen's own database, the ports, and an admin password — then starts the service. Kea connects afterward, live, through `/setup`. For a repeatable install, skip the prompts entirely with `sudo ./install.sh --answers <file> --unattended` (see [`docs/installation.md`](docs/installation.md)).

### Docker

Jen is configured entirely through `.env` (`JEN_*` variables) — `run.py`
generates `jen.config` inside the container on first start; never edit
`jen.config` by hand with Docker. The guided installer writes `.env`
for you:

```bash
cd jen
sudo ./install.sh --docker
```

Or by hand — **external** database (Jen's own DB lives on a server you run):

```bash
cd jen
cp .env.example .env      # fill in Jen DB + JEN_INITIAL_ADMIN_PASSWORD
                          # (Kea is optional — leave it blank to connect from /setup)
docker compose up -d
```

**Bundled** database (Docker runs MariaDB for Jen — the "ten minutes" path above):

```bash
cd jen
cp .env.example .env      # fill in MYSQL_ROOT_PASSWORD, JEN_MYSQL_PASSWORD,
                          # JEN_INITIAL_ADMIN_PASSWORD (leave the JEN_DB_*
                          # lines blank — Kea is optional too, same as above)
docker compose -f docker-compose.mysql.yml up -d
```

---

![Jen dashboard](docs/images/dashboard.png)

<details>
<summary>More screenshots</summary>

**Leases**
![Leases](docs/images/leases.png)

**Reservations**
![Reservations](docs/images/reservations.png)

**Subnets & scope options**
![Subnets](docs/images/subnets.png)

**Reports**
![Reports](docs/images/reports.png)

**The first hour — `/setup`, a six-step guided wizard a fresh install lands on once**
![Connect Kea](docs/images/setup-connect.png)
![What Jen found](docs/images/setup-found.png)
![The Kea host helper](docs/images/setup-helper.png)
![Baseline](docs/images/setup-baseline.png)
![Recovery point](docs/images/setup-recovery.png)
![Investigate](docs/images/setup-investigate.png)

**On a phone**

<p align="center">
  <img src="docs/images/phone-dashboard.png" width="30%" alt="Dashboard on a phone">
  <img src="docs/images/phone-leases.png" width="30%" alt="Leases on a phone">
  <img src="docs/images/phone-more.png" width="30%" alt="The More sheet on a phone">
</p>

These screenshots are generated by Jen's own browser test suite (`tests/e2e/test_docs_screenshots.py`) from a fictional dataset (`tests/e2e/demo_data.py`), so they never show a real network.

</details>

---

## What Jen does

Full detail, with the version each capability shipped in, is in [`docs/features.md`](docs/features.md). This is the quick reference — what each area does, and what it needs beyond the base install.

| Area | What Jen does | What it needs |
|---|---|---|
| Dashboard & monitoring | Live subnet utilization, recent leases, HA state, alerts, 7 built-in themes | — |
| Leases & reservations | Browse and release leases (export them where Jen reads Kea's MySQL tables); convert a dynamic lease to a reservation; bulk CSV import | `host_cmds` hook for adding, editing and deleting reservations; leases and reservations are read from Kea's MySQL database or from Kea itself (a Kea with a lease file or PostgreSQL needs no MySQL) |
| Subnets, pools & options | Edit pools, lease times, gateway/DNS, shared networks, DHCP options at every level, client classes, config history with restore | The server's Write mode: Kea's own API (`config-set` / `config-write`, no restart), or SSH + the [Kea host helper](#glossary) for a server whose file Jen writes |
| Import | From a Windows DHCP export or an ISC `dhcpd.conf`, reviewed and previewed before applying | The server's Write mode, as above |
| Diagnose | **Investigate a client** — a MAC, IPv4/IPv6 address, DUID or hostname resolved once, with Explain, Trace, Timeline, DNS, Config and a Changes tab (the config revisions that touched this client), one click from every row that names a client; Configuration Doctor; DNS↔DHCP reconcile | Trace needs the Kea host helper; IPv6 and DUID subjects need IPv6 turned on |
| Plan | Pool exhaustion forecast; Kea 3.2 readiness check | — |
| High availability | Live HA state, a per-subnet lease comparison across the pair, and a guided maintenance stepper (one HA relationship: Jen reads the servers it is given as one group and writes every one of them, so more than one HA relationship, or an HA pair beside a server with other subnets, is not supported) | the `libdhcp_ha` hook |
| Packet health | Drops, parse failures and NAKs from Kea's own counters, with Kea 3.2's richer drop reasons | Kea 3.2+ for drop-reason detail |
| Recovery | One encrypted bundle (Jen's database, config, keys, content); `install.sh --restore` puts it back | — |
| IPv6 (DHCPv6) | Leases, Devices, Reservations, Subnets, Dashboard and Search in a v6 view; author a starting `kea-dhcp6.conf` | Off by default; Kea built with DHCPv6 |
| Device management | Inventory with OUI fingerprinting, filter by type/subnet, custom icons | — |
| Notifications | 7 channels (Pushover, Telegram, Slack, ntfy, Discord, Email, Webhook), 23 alert types | — |
| Access control | 3 roles, per-subnet scope, TOTP/passkey MFA, SSO via OpenID Connect, full audit log | — |
| Plugins | 7 bundled add-ins — network discovery, IPAM, host watchdog, DNS sync, switch-port locator, Wake-on-LAN, presence | Each opt-in; some need an extra host tool (`nmap`, `snmpbulkwalk`) |

---

## How Jen talks to Kea

Jen is **agentless** — no resident agent runs on your Kea servers. One
Flask process reaches out to each Kea box over three channels, and the
only thing it ever puts on a Kea host is the optional
[Kea host helper](#glossary), a fixed-function script that runs only when
Jen invokes it over SSH (a server changed over the daemon's own API needs no SSH for that):

| Channel | Used for | Direction |
|---------|----------|-----------|
| **Kea command HTTP API** | Live status, config reads, HA state, lease statistics — via the Control Agent (`ca` mode) or straight to each daemon's own control socket (`direct` mode, for Kea 3.2+ which removed the Control Agent); configuration changes on a server whose Write mode is Live API | Jen → Kea |
| **Kea database (optional: MySQL/MariaDB)** | Lease and reservation data, when Kea keeps it in MySQL or MariaDB and Jen has an account on it, written only through the same tables/commands Kea's own tooling uses (mostly the `host_cmds` hook, never raw schema changes). Where Kea keeps leases in a file or in PostgreSQL, or Jen has no account, Jen reads them through Kea's own API instead | Jen ↔ Kea DB |
| **SSH** | On a server whose Write mode is the file over SSH: applying subnet/pool edits to `kea-dhcp*.conf`, validating the new config, restarting the service. On any server: reading logs | Jen → Kea host |

Every config change is validated against Kea before it is written,
backed up on the host, and recorded in Jen's config history (Servers →
Config history) so any change can be restored. A multi-server change
is pre-flighted everywhere before the first write and reverted if a
later server refuses it; a service that won't restart is reported, not
silently retried. Jen never modifies Kea's database schema — only its
data.

The tradeoff: this is deliberately built for a homelab-to-small-business
operator running a handful of servers, not a fleet. See
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full design and
threat model.

---

## Compatibility

Written by hand, then held to Jen's own CI by a test in both directions
(`tests/test_readme_compat_table.py`): every version CI runs must be in this
table and every version in this table must be one CI runs — if it isn't
tested here, it isn't claimed.

| | Tested |
|---|---|
| **Kea** | 3.0.5 (LTS) and 3.2.1 (stable) — real `kea-dhcp4` and `kea-dhcp6` images, weekly; 3.3.4 (dev, informational only) |
| **Operating system** | Ubuntu 22.04, Ubuntu 24.04, Ubuntu 26.04 |
| **Database** | MariaDB 10.11, MariaDB 11.4, MariaDB 11.8, MySQL 8.0 |
| **Python** | 3.10, 3.12, 3.14 |

Kea versions below 3.0 are not supported. Kea 3.2+ removed the Control
Agent — Jen talks to each daemon's own control socket instead (Settings
→ Kea → "Set up direct socket"), set up automatically from v5.29.0.

Which connection mode is tested against a real Kea: the weekly compat run
drives **direct** mode (each daemon's own HTTP control socket) against real
`kea-dhcp4` 3.0, 3.2 and 3.3. **Control Agent mode is not run against a real
Control Agent** — it is covered by unit tests against a stub that speaks the
same command format, so treat it as supported but not independently verified.

---

## First Login

Open `http://your-server:5050` and sign in as **`admin`**.

- If you set an admin password during install (`JEN_INITIAL_ADMIN_PASSWORD`,
  or the bare-metal wizard), use that.
- Otherwise Jen generates one at first boot and writes it to
  `/var/lib/jen/initial-admin-password` (also in the log / Docker logs).
  Jen requires you to change it immediately, then deletes the file.

From v5.67.0, a fresh install with Kea not yet connected lands you on
**`/setup`** after your first login: a six-step guided first hour that
connects Kea live, shows what it found, installs the Kea host helper,
captures a config baseline, makes a recovery point, and walks you
through investigating your first client. Every step can be skipped and
picked up again later from the Getting Started checklist.

---

## Upgrading

Download the **[latest stable release](https://github.com/ltkojak/jen-kea/releases/latest)** tarball, then:

```bash
tar xzf jen-vX.Y.Z.tar.gz
cd jen
sudo ./install.sh
```

The installer detects the existing version and upgrades in place. Config, SSL certificates, SSH keys, and user accounts are always preserved.

Settings → Updates offers a one-click in-app update once GitHub is ahead of the installed version. From v5.26.0, every release is signed (`ssh-keygen -Y sign`, ed25519) and the updater verifies that signature — alongside the existing checksum check — before installing anything; a release with no valid signature is refused, not installed with a warning.

From v5.32.0 there are two release channels. Every feature release is published first as a **beta** pre-release (`5.33.0-beta.1`) and becomes **stable** (`5.33.0`) once it has been run for real. Each install follows one channel, chosen on the same Updates page — stable by default; beta if you want to run releases early and report what you find. Switching back never downgrades. See the admin guide's "Release channels".

---

## Plugins

Jen supports optional plugins installable from **Settings → Plugins**.

| Plugin | Description | Repo |
|--------|-------------|------|
| Network Discovery | Scan subnets for devices not in Kea. Detects rogue devices, fires alerts. Requires nmap. | [jen-plugin-network-discovery](https://github.com/ltkojak/jen-plugin-network-discovery) |
| IPAM Lite | Full IP address space view. See every IP — available, dynamic, reserved, or static. Add labels, owners, notes. CSV export. | [jen-plugin-ipam](https://github.com/ltkojak/jen-plugin-ipam) |
| Host Watchdog | Probe chosen hosts (ICMP or TCP) on a schedule; alert when one stops answering and again when it returns. Requires `ping` on the Jen host. | [jen-plugin-watchdog](https://github.com/ltkojak/jen-plugin-watchdog) |
| Local DNS Sync | Push DHCP names into Pi-hole v6 or AdGuard Home so `nas.lan` resolves without Kea DDNS. A mandatory preview; only records it created are ever touched. | [jen-plugin-dns-sync](https://github.com/ltkojak/jen-plugin-dns-sync) |
| Switch Port Locator | Which switch port is this MAC on? Polls managed switches over SNMP. Requires `snmpbulkwalk` (package `snmp`). | [jen-plugin-switchport](https://github.com/ltkojak/jen-plugin-switchport) |
| Wake & Actions | Wake-on-LAN from a lease, reservation or device row, plus a list of saved hosts; rate-limited and audited. | [jen-plugin-wol](https://github.com/ltkojak/jen-plugin-wol) |
| Presence | Publish tracked devices' online/offline state to Home Assistant, MQTT or any HTTP endpoint. | [jen-plugin-presence](https://github.com/ltkojak/jen-plugin-presence) |

---

## Jen compared to ISC Stork

[ISC Stork](https://www.isc.org/stork/) is ISC's own graphical monitoring
and management tool for Kea and BIND 9. It and Jen solve overlapping problems
from opposite directions; every statement about Stork below is taken from ISC's
own pages, and anything those pages do not say has been left out. Checked on 2026-10-02 against ISC's pages: <https://www.isc.org/stork/> (what Stork is, PostgreSQL, MPL 2.0, Prometheus/Grafana), <https://stork.readthedocs.io/en/latest/overview.html> (agent per machine, BIND 9 read-only, configuration capabilities not all available), <https://stork.readthedocs.io/en/latest/usage.html> (the three user groups), <https://stork.readthedocs.io/en/latest/dhcp.html> (subnet management needs the `subnet_cmds` or `cb_cmds` hook) and <https://stork.readthedocs.io/en/latest/install.html> (LDAP through a hook).

| | **Jen** | **ISC Stork** |
|---|---|---|
| Architecture | Agentless — one process connects out to each server | An agent (`stork-agent`) installed on every managed server |
| Primary focus | Day-to-day **management** of Kea: edit subnets/pools/reservations, manage leases and devices | Monitoring of Kea and BIND 9, plus Kea configuration editing (subnets, shared networks, host reservations, global parameters); ISC's documentation says some configuration capabilities are not yet available |
| Config changes | Over Kea's own API (`config-test` / `config-set` / `config-write`), hash-guarded, no restart - or a validated SSH push for a host whose daemon may not write its file; host-side backup, pre-flight across servers, config-history restore | Through Kea's own hook libraries (`subnet_cmds` or `cb_cmds` for subnets); ISC notes that editing a Kea server directly bypasses Stork's locking |
| Shape | Kea only; one process, aimed at homelab to small business and a handful of servers | Kea and BIND 9; one Stork server with an agent on each managed machine |
| Access control | Three roles + per-subnet scoping, local accounts, TOTP/passkey MFA or OpenID Connect SSO | Three groups (`super-admin`/`admin`/`read-only`), local accounts, LDAP through a hook |
| Database | MySQL / MariaDB for Jen's own data (Kea may keep its leases and reservations in a file, MySQL or PostgreSQL) | PostgreSQL |
| Extras | Device inventory & OUI fingerprinting, multi-channel alerting, plugin system, custom branding | The agent is a Prometheus exporter, for Grafana dashboards; BIND 9 support is read-only (zones and zone contents) |
| License | GPL v3 | MPL 2.0 |

If you want Prometheus/Grafana dashboards or also manage BIND, use Stork.
If you want a single-process console to *operate* a small number of Kea
servers from any browser, that's what Jen is for — beyond editing, it answers
why this client got this address, what is about to run out, what changed, and
what to do before Kea 3.2.

---

## Glossary

Terms the docs use one way, everywhere:

- **Kea host helper** (`jen-kea-helper`) — a small, fixed-function
  script installed on each Kea server (one `sudo` grant, one binary)
  that performs config reads/writes, validation, and restarts on Jen's
  behalf. Jen never runs arbitrary commands on a Kea host.
- **Recovery bundle** — a single encrypted file with Jen's database,
  config, keys and content; restorable with `install.sh --restore`.
  Not a Kea backup — Kea's own data lives in its own database.
- **Change set** — the unit Jen uses to push one logical edit to every
  SSH-configured Kea server: every target validated before the first
  write, writes in sequence, already-committed targets reverted if a
  later one fails.
- **Subnet map** — the subnets Jen knows about and their display
  names, configured in Jen and kept separate from Kea's own subnet
  config, which Jen reads but does not define.

See [`docs/about.md`](docs/about.md) for the full picture — what Jen
is, is not, and requires — written for someone deciding whether to try
it, not for an existing user.

---

## Background

Jen was built by Matthew Thibodeau, an IT engineer with over two decades of experience. After deploying ISC Kea DHCP in his home lab, he found that ISC Stork fell short of what he needed — so he built Jen to fill that gap. It has grown from a homelab tool into a full-featured open-source DHCP management console.

---

## License

GPL v3 — Copyright 2026-2027 Matthew Thibodeau

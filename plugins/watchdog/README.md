# Host Watchdog — Jen Plugin

Probes chosen hosts on a schedule and alerts when one stops answering, and again when it comes back. [Network Discovery](https://github.com/ltkojak/jen-plugin-network-discovery) alerts when an *unknown* host appears; nothing alerts when a *known* host disappears — this plugin fills that gap.

> **IPv4 and IPv6 (since 1.3.0).** A target's address may be an IPv4 or an IPv6 address; see *IPv6 targets* below. Nothing IPv6 is shown, read or stored unless a target has an IPv6 address or IPv6 is switched on in Jen.

## Requirements

- [Jen](https://github.com/ltkojak/jen-kea) v7.4.0 or later (1.3.0 reads Kea's IPv6 reservations through Jen)
- `ping` on the Jen host for ICMP targets — Ubuntu's `/usr/bin/ping` (package `iputils-ping`) carries `cap_net_raw`, so a single unprivileged `ping -c 1` works the same way Network Discovery's neighbor-table read does; Settings → Plugins offers an **Install** button on a systemd host (through Jen's root-run plugin service)

## Why ping works unprivileged

Jen runs as an unprivileged service user. Sending a raw ICMP echo request normally needs `CAP_NET_RAW` — but Ubuntu's own `/usr/bin/ping` binary already carries that capability (`getcap /usr/bin/ping`), so running it as a *subprocess* (`ping -c 1 -W 1 <ip>`) needs no privilege from Jen itself, the same trick Network Discovery relies on for its own neighbor-table read. A `tcp:<port>` target skips ping entirely and does a plain TCP connect, which never needs any capability.

## Features

- **First steps on an empty page**: until the first target is added the page shows a *Getting started* card in place of the table and its filters - add a target, what Watchdog then does (it probes each target on its interval, 5 minutes unless you pick a longer one, and calls it down after the failed checks in a row you chose, 3 unless you change it), and where its two alerts are set (Settings - Alerts)
- **Targets** from a Kea reservation, an IPAM Lite entry (when that plugin is installed), or any bare IP — the Add Target picker offers the first two, and always accepts a manual address
- **Two probe types**: `ping` (ICMP) or `tcp:<port>[,<port>]` (any one port answering counts as up). Ports are whole numbers from 1 to 65535, and the whole probe string is stored in a 40-character column, so a TCP probe takes about seven four-digit ports at most; a longer one is refused with a sentence that says so
- **Configurable per target**: check interval (1–60 min) and how many consecutive failures before it counts as down (1–10)
- **State machine**: `unknown` until the first result, `up` on any success, `down` only after the configured run of consecutive failures — a single blip doesn't flip a healthy target down early. Every *transition* — not every check — sends an alert and writes an event
- **7-day uptime %** and per-target history (last 50 checks, with RTT) on every row
- **"Watch this host"** row action on Jen's Reservations page; the link carries the MAC, address and hostname, never a subnet (the subnet is worked out from the address on the server)
- **Investigate** on every target row, Jen's own action for a row that names a client (given the target's MAC, or its address when it has none)
- Discovered in Jen's global search by label or IP
- **On the Investigation page** (Jen 5.68.0): a card under "What else Jen knows" for a client a target watches — does it answer, since when, how many checks in a row have failed; a down target also appears in the page's one-line answer
- **JSON API**: `GET /api/v1/plugins/watchdog/targets` (read key), `POST …/targets` (write key), both scoped to the calling key's accessible subnets
- Respects Jen subnet access control: a target on an address inside a Kea subnet is visible only to users who can see that subnet; a target on an address in *no* Kea subnet at all (an unmanaged network) is visible only to unrestricted users, the same rule IPAM Lite's own unmanaged subnets use. Every route judges the target's own stored subnet (never a `subnet_id` the caller typed): history, pause/resume and delete included, and a target the caller cannot see is answered like one that does not exist. Adding, pausing, resuming and deleting targets all need admin — viewers are read-only

## IPv6 targets

A target's address may be an IPv6 address (since 1.3.0). It is stored compressed and in lower case, so two spellings of one host are one target (`wd_targets.ip` is widened to 45 characters by migration 5). Not accepted, each with its own sentence on the page and in the API's answer: an address with a zone index (`fe80::1%eth0`), a link-local address (`fe80::/10`, valid on one link only, which Jen's host cannot name), and an IPv4-mapped address (`::ffff:10.0.0.5`, which is the IPv4 address: enter it as that). An IPv6 address is accepted whether IPv6 is on in Jen or not, because a probe needs no Kea; the page only offers it as an example, and offers Kea's IPv6 reservations in the picker, when IPv6 is on.

A target's subnet is an IPv4 subnet id. An IPv6 address belongs to the IPv4 subnet its IPv6 subnet is **paired** with (Jen's `paired_subnet4_id`), and to no subnet when that IPv6 subnet has no pair or none holds the address. A target in no subnet is visible to accounts and API keys that see every subnet only, the same rule as an IPv4 address in no Kea subnet.

An IPv6 ping is `ping -6 -c 1 -W 1 <address>`; a TCP probe connects to the address. On a Jen host with no IPv6 (the kernel has none, or there is no route or source address for it) an IPv6 target is *could not probe*, never *down*. A router's answer ("no route to destination", "no route to host", "administratively prohibited") is a down host: since 1.3.1 a "network is unreachable" counts as this host's own only when a UDP connect to the address fails here too. With IPv6 on, the Add Target picker also lists each address of Kea's IPv6 reservations (never a delegated prefix), and when Jen could not read a half of the list the picker says so under the field with the sentence Jen's store gave.

## Probing budget

Every due target is probed through one shared 8-thread pool, one run at a time, budgeted at 30 seconds total per periodic tick — which runs every 5 minutes, Jen's own floor for any plugin's periodic job; a target's own 1-minute interval choice means "checked on every tick", not literally once a minute. A run that takes longer than its budget just leaves the slowest targets for the next tick rather than blocking it — a watchdog that hangs waiting on itself would be a poor watchdog.

A probe has three answers: the host answered, the host was asked and did not answer, and *could not probe* — `ping` is not installed or reported an error of its own (it may not open its socket, or the Jen host has no route to that network), the Jen process ran out of file descriptors, or (since 1.3.0) the probe itself broke inside Jen with an error that is not a socket's answer. A `ping` that does not come back in time is *no reply*, a failed check. Only the second counts toward "down". A probe that could not be made stores no check, leaves the target's state and failure count as they were, and shows its sentence under the state on the page; the next tick asks again. A check is stored with the start of the tick that made it, so a 5-minute target is checked on every tick however long the run before it took.

## Recorded for the audit trail, not displayed

Three columns of `wd_targets` are written when a target is added and read by nothing in this plugin: `created_by` (who added it, a username or `api:<key name>`), `created_at`, and `source` (`reservation`, `ipam` or `manual`, where the Add Target picker found the address; the list query selects it, and no page or API response shows it). They stay in the table as the record of how each target came to be watched, and a support question about one can be answered from the database. They are not dropped, and a later release may show them.

## Installation

Open Jen → **Settings → Plugins** and click **Install** next to Host Watchdog. Jen downloads the release pinned in its plugin registry, verifies its checksum, and enables it; restart Jen when prompted.

To install by hand instead (a checkout without registry access), unzip `plugin.zip` from the release tag you want into `/var/lib/jen/plugins/watchdog/`, then enable it from Settings → Plugins and restart Jen.

## Development

`python3 tools/verify.py --build` rebuilds `plugin.zip` deterministically from the tree and runs the same checks CI runs on every push and tag: the zip matches the tree byte-for-byte, no template carries an inline event handler, an inline `style=` attribute or an un-nonce'd `<script>` (Jen's CSP executes neither of the first and last), `manifest.json`'s version matches the top `CHANGELOG.md` entry, and `plugin.py` compiles and passes ruff. The committed `plugin.zip` is the artifact Jen installs, so rebuild it in the same commit as any change.

`python3 tools/test_plugin.py` exercises every pure function (the probe-string parser, the ping-output parser, the state machine, due-target selection, uptime maths) against hand-built inputs — no Jen, database, or network access needed.

## Version History

See [CHANGELOG.md](CHANGELOG.md).

## License

GPL v3 — Copyright 2026-2027 Matthew Thibodeau

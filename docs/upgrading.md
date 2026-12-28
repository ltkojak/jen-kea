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

## 7.4.1: Ubuntu 26.04, saves that fail whole, and fixes from 7.4.0

One step (7.4.1). No migration, no configuration change, no new sudoers line and no helper update: the Kea host helper is still build 27. Three bundled plugins come with it: IPAM Lite 1.10.2, Presence 1.4.2 and Network Discovery 1.5.2.

**1. Before you move Jen to Ubuntu 26.04, check your own CA.** 26.04 is now supported. If your mail server, webhook, DDNS provider or single sign-on server uses a certificate from your own CA, its CA certificate needs `keyUsage` (with `keyCertSign`) on 26.04, or the connection is refused. The connection to Kea's API is judged as before. See `docs/troubleshooting.md`, "A server with your own CA is refused after moving Jen to Ubuntu 26.04".

**2. A Kea host on Ubuntu 26.04 needs the helper.** sudo-rs does not read two lines of the legacy sudoers grant, so kea-dhcp6 restarts and the log tail do not work through that grant.

**3. You may see an error where a save used to succeed.** A lost database connection or a deadlock could write only part of a save, with no error. It now writes nothing and reports an error. Do the save again.

**4. An import into two or more servers may now be refused.** It is refused when the servers would not end the same. The preview names what differs. Make the files agree and preview again. An import now keeps a client class kea-dhcp4 already has, and adds an option definition for option 43 when your configuration has none.

**5. A limited account sees less.** Explain, the Investigation page, search and the Timeline no longer show a limited account or API key the holder of a global reservation.

**6. Deleting an IPv4 subnet removes more.** The delete now also unpairs any IPv6 subnet paired with it, takes it out of alert channel scopes, leaves its devices and events with no subnet, and deletes its DHCPv4 client problems and its note. It does not change the single sign-on subnet map; it names the groups that still list the ID.

**7. A change Kea accepted and did not confirm reads NOT PROVED,** not ROLLBACK FAILED. **Settle it now** ends the notice.

**8. A server on Live API may refuse a change.** It does so when the configuration holds an option with sub-options, such as 43, 82 or 122, written as bytes that Kea does not report. The message names the option and the place. For option 43, save it again on the Options page. For the others, use File over SSH for that server. See `docs/troubleshooting.md`.

**9. Going back to 7.3.2.** On a Kea host whose clock is ahead, the lines still in the log tail are counted once more. In one measurement, 202 refusals were counted for 131 written.

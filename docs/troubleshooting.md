# Jen Troubleshooting Reference

---

## Before opening an issue: attach a support bundle (v5.33.0)

**Settings → System → Support bundle → Download** produces
`jen-support-<host>-<date>.zip` with everything a bug report needs —
versions and channel, Health Center results, HA state, drift, each
server's latest Kea config, plugin state, schema versions, recent audit
and alert rows, and a scrubbed tail of the Jen log. Passwords, keys,
tokens and secrets are masked before anything is written and the
archive is built in memory, never stored. Read `README.txt` inside it
if you want to check what was included. If Jen logs to journald (no
`[server] log_file`), also attach `journalctl -u jen -n 500 --no-pager`.

If Jen itself won't start, the bundle can't be made; the sections
below cover that.

## Jen Won't Start

**Check the logs first:**
```bash
sudo journalctl -u jen -n 50 --no-pager
```

### The installer stopped after the database question, or Jen restarts every five seconds (v5.67.0-beta.18)

**Symptom.** `sudo ./install.sh` printed "Could not reach Jen database", you chose to continue (older installers offered that), and the script ended with no service — or the service is installed but `systemctl status jen` shows it restarting every five seconds. **Cause.** Jen runs its schema migrations against the database in `[jen_db]` before it serves anything; if that database does not answer, the process exits and systemd (`Restart=always`, `RestartSec=5`) starts it again, for ever. There is no page to log in to, so there is nothing to "finish in Jen". **Fix.** Make `[jen_db]` in `jen.config` (host, user, password, database) match a MariaDB/MySQL database that answers, then `sudo systemctl restart jen`. On a machine with no database server, run the installer again and answer `y` to "Install MariaDB on this machine and create the database now?" (or set `JEN_DB_INSTALL_LOCAL=yes` for an unattended install); it installs MariaDB, creates the database and user, and tests them. What the installer ran, and what failed, is in `/var/log/jen-install.log`.

### SyntaxError on start

The application tree is corrupted or incompatible with your Python
version. As of v5.14.0 the live code is under
`/opt/jen/current/app/` (a symlink to `releases/<X.Y.Z>/app/`); older
installs have it flat at `/opt/jen/`.

```bash
sudo /opt/jen/current/venv/bin/python -m compileall -q /opt/jen/current/app/jen
```

Fix: `sudo ./install.sh --repair` from the tarball rebuilds the current
release's `app/` and `venv/` and re-activates it.

### Config file not found

```
FileNotFoundError: Config file not found: /etc/jen/jen.config
```

Fix:
```bash
sudo cp /path/to/jen/jen.config.example /etc/jen/jen.config
sudo nano /etc/jen/jen.config    # fill in your values
sudo chown www-data:www-data /etc/jen/jen.config
sudo chmod 600 /etc/jen/jen.config
sudo systemctl restart jen
```

### Missing required config values

```
ValueError: Missing required config values: [('kea', 'api_pass')]
```

Fix: Open `/etc/jen/jen.config` and ensure all required fields have values — no placeholders like `your-password`.

### Missing Python packages

```
ModuleNotFoundError: No module named 'flask'
```

Fix: run `sudo ./install.sh --upgrade` from the extracted tarball of the release you have installed. It builds Jen's Python environment again (needed after moving from Ubuntu 24.04 to 26.04).

### Permission denied on config or files

```
PermissionError: [Errno 13] Permission denied: '/etc/jen/jen.config'
```

Fix — the application tree is root-owned on purpose (read-only to the
service account); only `/etc/jen` and `/var/lib/jen` are the service
user's:
```bash
sudo chown -R root:root /opt/jen && sudo chmod -R a+rX /opt/jen
sudo chown -R www-data:www-data /etc/jen /var/lib/jen
sudo chown "$(id -u www-data):www-data" /etc/jen/jen.config
sudo systemctl restart jen
```

---

## An installer of 7.4.2 or earlier removed your MySQL server

**What happened.** On a machine that already ran MySQL, an installer up to 7.4.2 could offer "Install MariaDB on this machine and create the database now?" (when it could not log in to the server that was there). Installing `mariadb-server` makes apt remove MySQL's server packages, so whatever used that server, a Kea lease database for example, stopped working. From 7.4.3 the installer refuses to do this.

**How to tell.** `mariadb-server` is installed, and apt's log (`/var/log/apt/history.log`) has a `Remove:` line that names MySQL's server packages. On Ubuntu 22.04 and 24.04 there is also a directory `/var/lib/mysql-8.0`: MariaDB's package renamed MySQL's data directory and did not delete it. On 26.04 MariaDB uses `/var/lib/mariadb` and MySQL's files stay in `/var/lib/mysql`.

**The way back.** It puts MySQL in place of MariaDB again, with its old data, and moves Jen's database across. Anything else that was put into MariaDB since must be saved first: it is not moved (the files stay in `/var/lib/mysql-mariadb` on 22.04 and 24.04 and in `/var/lib/mariadb` on 26.04).

1. Save Jen's database from MariaDB, make the dump loadable by MySQL, and stop Jen:

   ```bash
   sudo sh -c 'umask 077; mariadb-dump jen > /root/jen-db.sql'
   sudo sed -i 's/utf8mb4_uca1400_ai_ci/utf8mb4_0900_ai_ci/g' /root/jen-db.sql
   sudo systemctl stop jen
   ```

2. Install MySQL again. apt removes MariaDB's server to do it:

   ```bash
   sudo apt-get install mysql-server
   ```

   On 22.04 and 24.04 MySQL stays stopped after this (`/etc/mysql/FROZEN` says why); step 3 puts that right.

3. **Only where `/var/lib/mysql-8.0` exists** (22.04 and 24.04), give MySQL its own data and settings back. On 26.04 the package alone brings the old data back: skip this step.

   ```bash
   sudo systemctl stop mysql
   sudo mv /var/lib/mysql /var/lib/mysql-mariadb
   sudo mv /var/lib/mysql-8.0 /var/lib/mysql
   sudo mv /etc/mysql/debian.cnf-8.0 /etc/mysql/debian.cnf
   sudo rm /etc/mysql/FROZEN
   sudo update-alternatives --install /etc/mysql/my.cnf my.cnf /etc/mysql/mysql.cnf 300
   sudo update-alternatives --set my.cnf /etc/mysql/mysql.cnf
   sudo systemctl daemon-reload
   sudo systemctl restart mysql
   ```

4. Create Jen's database on MySQL. Start `sudo mysql` (or `mysql -u root -p` where MySQL's root account has a password) and run, with the password that is in the `[jen_db]` section of `/etc/jen/jen.config`:

   ```sql
   CREATE DATABASE jen;
   CREATE USER 'jen'@'%' IDENTIFIED BY '<the password from [jen_db]>';
   GRANT ALL PRIVILEGES ON jen.* TO 'jen'@'%';
   FLUSH PRIVILEGES;
   ```

5. Load Jen's data and start it again:

   ```bash
   sudo sh -c 'mysql jen < /root/jen-db.sql'        # or: sudo sh -c 'mysql -u root -p jen < /root/jen-db.sql'
   sudo systemctl start jen
   ```

6. If Kea on this machine keeps its leases or reservations in that MySQL, restart it (`sudo systemctl restart isc-kea-dhcp4-server`, and kea-dhcp6 the same way if it runs). When Jen's pages show your data, remove the dump: `sudo rm /root/jen-db.sql`.

## Internal Server Error (500) in Browser

**Check logs for the specific error:**
```bash
sudo journalctl -u jen -n 20 --no-pager
```

### Unknown column in SELECT

```
pymysql.err.OperationalError: (1054, "Unknown column 'X' in 'SELECT'")
```

The Kea MySQL schema differs from what Jen expects. This can happen after a Kea upgrade.

Fix: Check the actual column names:
```bash
mysql -u kea -p -h YOUR-KEA-SERVER kea -e "DESCRIBE dhcp4_options;"
```

### Can't connect to Kea database

This applies only where Jen reads Kea's MySQL database (`[kea_db]` has a host). A Kea with a lease file or PostgreSQL, or one Jen has no account on, needs no such connection: leave Kea's database empty and Jen asks Kea through its API.

```
pymysql.err.OperationalError: (2003, "Can't connect to MySQL server")
```

Causes and fixes:
1. MariaDB not running on Kea server: `sudo systemctl start mariadb`
2. MariaDB not accepting remote connections: check `bind-address = 0.0.0.0` in `/etc/mysql/mariadb.conf.d/50-server.cnf`
3. Firewall blocking port 3306: check firewall rules on Kea server
4. Wrong credentials in `jen.config`: verify host, user, password, database

Test the connection manually:
```bash
mysql -u kea -p -h YOUR-KEA-SERVER kea -e "SELECT 1;"
```

### Can't connect to Jen database

Same troubleshooting as Kea database above, but for the `jen` database and `jen` user.

---

## Subnets Page is Blank

Jen can't reach the Kea API.

**Test the API:**
```bash
curl -su kea-api:YOUR-PASSWORD -X POST http://YOUR-KEA-SERVER:8000/ \
  -H "Content-Type: application/json" \
  -d '{"command":"version-get","service":["dhcp4"]}'
```

Expected: `[{"result": 0, ...}]`

**If result is 1 with "Server has gone away":** Kea DHCP service has crashed.
```bash
# On your Kea server
sudo systemctl status isc-kea-dhcp4-server
sudo systemctl start isc-kea-dhcp4-server
```

**If connection refused:** Kea Control Agent is not running.
```bash
sudo systemctl status isc-kea-ctrl-agent
sudo systemctl start isc-kea-ctrl-agent
```

---

## Kea Crashed After MySQL Restart

If MariaDB restarts (for config changes, updates, etc.) Kea may shut itself down.

**Prevent this** by adding reconnect settings to both `lease-database` and `hosts-databases` in `/etc/kea/kea-dhcp4.conf`:

```json
"on-fail": "serve-retry-continue",
"reconnect-wait-time": 3000,
"max-reconnect-tries": 10
```

Then validate and restart Kea:
```bash
sudo kea-dhcp4 -t /etc/kea/kea-dhcp4.conf
sudo systemctl restart isc-kea-dhcp4-server
```

---

## Subnet Editing Fails

### SSH connection refused or timed out

```
SSH error: [Errno 111] Connection refused
```

Check that SSH is running on your Kea server and the host/user in `[kea_ssh]` config is correct.

### Kea host helper (v5.11.0+)

**A change over the API says the daemon may not write its file ("Unable to open file ... for writing").** The daemon runs as an unprivileged account (`_kea` on Debian and Ubuntu) and the file belongs to root. Jen undid the change, remembered the refusal on the server's card and will not plan another change to that server until it is fixed. With SSH: press **Allow the daemon to write its file** on step 2 of the card (helper build 19, a recent confirmation of your password), then **Run check** again. Without SSH: make the file writable by the daemon's account on the host (its group and `g+w` on the file; not the directory), then press **I have fixed it**. **Take the write right back** returns the file to 0640.

**"Live API is not ready: ..." on a server's card or badge (blocked).** The gate that every change meets says why: the facts are older than seven days and the daemon has not answered since, a fact the consent you gave does not cover appeared (an include, no authentication, a failing `config-test`, no write for the daemon's account), the server now points at a different Kea, or a write was refused and remembered. Run the readiness check on the Write mode card, read what it found and tick step 3 again where it asks; fix the daemon where the sentence says.

**"the record of an earlier change on <server> cannot be read; nothing is sent until it can".** Jen keeps a record of a change while it is being made. The database could not be read, so Jen does not guess that nothing is pending. Restore the database connection; a read-only page still works. **"a change of ... shows in the daemon's configuration"** (until 7.4.0-beta.3 the card said "is live and its file write is not proved yet"): the daemon shows the change and Jen has no answer from Kea that it accepted it. Usually Jen stopped between `config-set` and `config-write`, or the answer to `config-set` was lost; it is also what a daemon shows when it REFUSED the change and holds the refused document. A read cannot tell the two apart, so the card does not say "live". Press **Settle it now** on the card, or make the next change: Jen sends the daemon the configuration it shows once more (a `config-set`) and Kea's answer decides. Accepted: the file is written and the record finished. Refused: the record stays, nothing is written, and the line names the way out (restore the revision you want from Config history, or restart Kea on that host).

**What Settle it now does, and what it needs (from 7.4.0-beta.4 in these words).** A settlement is a write: it sends the running daemon a whole `config-set` of the configuration the daemon itself shows, and then, for a change the daemon holds, a `config-write`. So it asks what every write over the API asks first: the daemon is in write mode Live API, no investigation logging session is being restored, and a readiness check with your consent is on record for the server as it is configured NOW. Jen reads the configuration and its digest in one request, asks the digest again immediately before the set, and sends nothing when it moved ("the configuration of kea-dhcp4 on ... changed before the set ... so nothing was sent": press the button again). Kea has no compare-and-set, so what stays open is one request wide: a change made by something else between that last question and the set is written over.

**"did not answer config-set, and its configuration changed before a second attempt ... so nothing more was sent".** Jen sends a `config-set` that got no answer once more, and before the second attempt it asks the daemon's digest again. The digest was not the one this change was built from, so Jen stopped: either the first attempt arrived and only its answer was lost, or something else changed the daemon in between (another client's `config-set`, a restart on an edited file). Jen does not guess which and writes nothing to the file. The record of the change stays on the Write mode card; **Settle it now** asks Kea. "its digest could not be read before a second attempt" is the same stop for a daemon that did not answer the question.

**A lost reply no longer ends there when the daemon shows the change (7.4.0-beta.4).** Before it stops, Jen asks the daemon what it runs (and asks again, up to three times, when the question gets no answer). When that is the change and nothing else, Jen sends the daemon the document it shows, which is what Settle it now would send, and takes Kea's answer to that: accepted, the change is proved and written to the file, and the change set goes on to the next server as if the first answer had arrived; refused, the previous configuration is put back. Only when the daemon shows something else, cannot be read or does not answer again does the change end unproved, and the line says which of the three Jen read: the daemon "runs this change and nothing else" and the set that would have proved it was not answered either (Settle it now finishes it); the daemon "does not run this change and nothing else: Kea may have refused it and kept part of it, or something else changed the daemon" (Settle it now will not finish it: restore the revision you want from Config history, and until then the daemon runs what it holds); or the daemon could not be read, or (7.4.0-beta.5) the set that would have proved it was never sent because the configuration moved first. A record younger than two minutes is not settled or restored over, and the line and Settle it now say how long to wait. Until this release one lost reply on the second server of a pair rolled the first server back and left the second running the change.

**"NOT PROVED" in a change set's result (7.4.0-beta.4).** A server whose transport is Live API was sent the change and Jen could not prove it: Kea did not answer it, or (7.4.1) answered it and then left the `config-write` or the read that proves it unanswered. The daemon may or may not run the change. Where the `config-set` itself went unanswered, its file does not hold it; after an answered one, the line says that the file may or may not hold it. The server's own line above it says what Jen read there. Where the daemon runs the change, **Settle it now** on that server's Write mode card finishes it there; the servers the change set had already changed were put back and do not have it, so make the change again afterward or the servers differ. Where the daemon does not run the change, restore the revision you want from Config history. The notice on the Servers page says the same thing as the flash, and it goes when the change is settled or the next change of that daemon ends clean (7.4.0-beta.5). The line used to read "ROLLBACK FAILED" with the by-hand instruction to `config-set` the previous revision or restart Kea, which told the operator to undo a change that was live; that sentence now appears where it is true: for a File over SSH server, and for a Live API server that refused the change and could not be given its previous configuration again (restart Kea there, as its own line says). From 7.4.1 a server the change was never sent to is not listed as needing hands.

**After a change that was not proved (7.4.1).** *Settle it now* and the next change of that daemon end the Servers notice and Health's row together with the record, whichever step of the change got no answer. When the change set had put a server back, finishing the change says which one, so that you can make the change again. A File over SSH write whose answer was lost is read back twice, a few seconds apart and with the host's own lock taken between the two reads, before Jen says the file is unchanged; a write that starts on the host later than that is not seen. A restore from Config history asks the file the same question when the answer to its write is lost: a write that landed goes on to the restart, and a file Jen cannot speak for is a notice on the Servers page.

**"a change of ... is unresolved: the daemon's configuration holds everything the change wrote, and ... Jen cannot tell whether the daemon's configuration is this change".** A settlement finishes a change only when the daemon's configuration EQUALS the change: everything the change wrote is there, and nothing is there that the change took away or that somebody added since (the defaults Kea writes out for its version, and an empty list or object, are not a difference). The line says which half it could not answer. "it also holds *path*, which the change does not say" names the first key the daemon runs that the change does not: something the change took away that never arrived (a client class detached from a subnet that the daemon still has, where 7.4.0-beta.3 could say "was finished now"), something added to the daemon since, or a default of this Kea version that Jen does not know. "Jen has no record of the defaults this version of Kea writes out" means the second half could not be asked at all. Either way nothing was sent and nothing was written. Compare the pending revision with the daemon's configuration at that path, and with the newest revision in Config history, by hand; then restore the revision you want. The restore replaces the record.

**A change left pending on a server whose Kea address, SSH user or config path was changed since.** *Settle it now* answers "now points at a different Kea, or reads a different file, than the one that was checked": the consent on record was given for the server as it was. Press **Run check** under *Readiness check*, tick what the card asks, and press **Record consent** (or, from Read-only or File over SSH, switch to Live API). That one request reads the facts, judges your ticks against them and then settles the change before it records the consent; its line begins "an unsettled change was settled first". A switch that is refused for a tick it was not given has sent the daemon nothing.

**"<first server> was sent its configuration a moment ago and has not returned to its HA state; settle this one when it has".** Two servers of an HA pair each had a change to settle. A `config-set` puts a member of a pair in WAITING for about two seconds and its partner does not take over meanwhile, so Jen does not settle the second while the first is away: it asks the first server's `ha-heartbeat` for up to 15 seconds. Press **Settle it now** for the second server (or make the change again) a few seconds later.

**The card says the config file does not match the running config.** Step 2 names the first path where they differ ("at Dhcp4.valid-lifetime: the file says 1, the daemon 2"; a value under a key that names a secret is not shown). Someone edited the file by hand and the daemon never loaded it, or a change was not persisted. Restart Kea there so the daemon loads the file, or - if the daemon's configuration is the one you want - tick that you tick *The config file has an edit the daemon never loaded; discard it* in step 3 before switching; Jen never overwrites it without that tick. A path that is only a spelling Kea reports differently (a list where the file has one object, a default left out) is a bug to report: it belongs in section 3.17's tables.

**The card says the helper is older than build 19.** Step 1 is red and names the build the host has: press **Update helper** on the row. Until it answers, the check cannot say whether the file uses include or matches the running config, and the switch is held.

**The readiness check says the config file uses include.** The daemon reports the merged configuration and `config-write` renders one flat file, so Jen does not recommend the API transport while an `<?include "...?>` directive is present; the card names the included file. Keep the server on the file path, or fold the included file into the main file first.

**"the file on <host> was written at <time> and the daemon last loaded its configuration at <time>; the daemon has not loaded that edit" (7.0.0-beta.5).** Before Jen lets `config-write` render the daemon's configuration over the file on a Live API server's host, it asks the host and the daemon - not a model of Kea's defaults: was the file written before the daemon last loaded a configuration (the host's own clock, from `jen-kea-helper` build 22), is it Jen's own rendering of what the daemon runs, or is it the file this change was planned over? The sentence prints both times, in UTC, so you can see the order of events, and - best effort - the first path where the file and the daemon differ. Someone edited the file by hand after the daemon last loaded it (or a change was not persisted). Restart Kea there, or reload its configuration (`config-reload`), so the daemon loads the file - then the same change is accepted and the file becomes Kea's rendering of it - or discard the file's edit from the server's card (it stays in Config history). A `touch` of the file moves its time and is refused the same way: reload or discard. "the daemon's own load time needs helper build 22" means that host's helper is older: press **Update helper**; until then only a file Jen itself rendered is accepted. For kea-dhcp6 the sentence is "the daemon's own load time for kea-dhcp6 needs helper build 23": a helper at build 22 asks kea-dhcp4's control socket only and knows no load time of kea-dhcp6, so the same **Update helper** is the answer (and the sentence of a kea-dhcp6 name on the card, `<server> (kea-dhcp6)`, is the kea-dhcp6 block's own). "the daemon's own load time could not be read (the socket did not answer)" names the cause: the helper could not reach the daemon's control socket (an https socket, a unix socket outside Kea's directories, a credential file it will not read).

**Trace says it needs the Kea host helper.** Trace (v5.49.0) is helper-only: it never falls back to the legacy `sudo tail` grant (which cannot serve 1000 lines). Settings → Kea → SSH → **Install helper** (needs the legacy grant present once — see *Legacy grant* in the admin guide), then try again.

Every Kea-side action Jen performs goes through `jen-kea-helper` at
`/usr/local/sbin/jen-kea-helper`, behind one sudoers line. **Settings →
Kea → SSH** shows the version for each host that has it — `v1` through
`v7` (v5.16.0 shipped `v2`, v5.23.0 `v3` for D2, v5.29.0 `v4` for the
https "Set up direct socket" push, v5.49.0 `v5` for bounded `tail-log`,
v5.66.0 `v6` for signed updates, v5.66.0-beta.2 `v7` for a hardened
update path — no protocol change, so a `v7` host also shows a build
number, e.g. **"v7 (build 7)"**; a helper-only fix ships as a higher
build on the same `v7`). A `v1` host works but shows an "upgrade
available" hint; a `v3` host works for everything except the https
socket setup, which says **"https setup needs jen-kea-helper v4+"**
until you press **Update helper**. Either way the fix is the same
button — and once a host shows **v6** or newer, that button needs no
sudoers grant at all; see *"Signed helper update refused"* below.

Two failure signatures, both meaning the helper did not answer. Jen then falls back to the legacy root
`python3` path for that host, which works only where that grant exists:

- `sudo: a password is required` — the **sudoers line is missing** for
  this SSH user. Add
  `youruser ALL=(root) NOPASSWD: /usr/local/sbin/jen-kea-helper` to
  `/etc/sudoers.d/jen-kea-helper` (`sudo visudo -c -f` it).
- `jen-kea-helper: command not found` / `No such file or directory` —
  the **helper isn't installed**. Use **Install helper** in Settings →
  Kea → SSH (needs the legacy `/etc/sudoers.d/jen-kea` grant present
  once), or copy it by hand — the verified one-liner in **Admin Guide
  → Kea host helper** (v5.66.0-beta.2 ships `jen-kea-helper.sig`
  alongside the helper itself in `/opt/jen/current/app/`, so the same
  offline procedure there works straight from the Jen host's own tree,
  no network needed on either side).

**Investigation logging can crash a busy daemon on Kea 3.0.4 or earlier.** Kea before 3.0.5 (ISC change 2414) could crash under heavy load from the debug logging of dropped packets, which is the level investigation logging turns on (DEBUG 55 on the `kea-dhcp4` logger). On a busy daemon running 3.0.4 or earlier, turning it on can stop the daemon: upgrade the Kea host to 3.0.5 first. The 3.0.5 packages add `Restart=on-failure` to the systemd unit, so the daemon comes back by itself; earlier units do not restart it. The Kea host's own timer still puts the logger back at the deadline after a crash.

**"Investigation logging is not switched on (early access in 5.68, off by default)" (v5.68.0-beta.30).** Turning logging on is opt-in: a superadmin switches it on under **Settings → Kea → Investigation logging**. Nothing else is affected - a session that is already on is still restored and shown.

**"the helper could not ask Kea directly" (v5.69.0-beta.1, helper build 18, `socket_note`).** Beside a failed restore, Health names why the helper did not ask the running Kea for its logger:
"the credential file is not one the helper reads" means the control socket's `user-file` / `password-file` is not a regular file with ONE link directly in `/etc/kea`, owned by root or by Kea's own
account, and writable by neither group nor everyone (`sudo chown root:root /etc/kea/<file>; sudo chmod 640 /etc/kea/<file>` - and no second hard link to it); "the unix socket is outside the
directories the helper connects to" means `socket-name` is not under `/run/kea`, `/var/run/kea` or `/tmp`; "the http socket is https or not local" means the helper only speaks plain HTTP to this host.
Restores still finish from Kea's log or a fresh process; this is the reason they cannot be confirmed from the daemon's own answer.

**"the Kea host helper would not run the check as root" (v5.69.0-beta.1, helper build 18).** When no systemd unit of the two names Kea's packages use (`kea-dhcp4-server`, `isc-kea-dhcp4-server`) is
found and a `_kea` or `kea` account exists, the helper refuses to validate a config as root, because the daemon will read it as that account. A daemon run under another account name, or from a unit named
otherwise, is outside what the helper can tell: the fix is for the unit to carry one of the two names (a `[kea_ssh]` setting that names the unit is planned).

**"restart refused: the restart budget could not be recorded on disk" (v5.69.0-beta.1, helper build 18).** The helper spends a session's one restart of Kea only after it has written that
fact to `/var/lib/jen-kea-helper/investigation-dhcp4.json` and synced the directory, so a helper killed between the restart and the end of its work can never restart Kea a second time. This
message means the write failed (a full disk, a read-only `/var/lib`, an I/O error - the text names it): nothing was restarted, the session stays unresolved and the next minute's tick tries again.
Free the space or fix the filesystem; to end the session now once the cause is fixed, `sudo jen-kea-helper --self-restore --now`.

**"the state directory cannot be read" (v5.69.0-beta.1, helper build 18).** The timer's tick could not list `/var/lib/jen-kea-helper` (permissions, an I/O error). It used to read as "nothing is
armed"; it is now a failed tick (the unit shows `failed`, exit status 1, and the next minute tries again) because not being able to look is not proof that nothing is there. Check the directory
(`root:root`, mode 0700) and run `sudo jen-kea-helper --self-restore --now` once it can be read.

**"the config lock could not be taken" (v5.69.0-beta.1, helper build 18).** The restore waited up to a minute for the helper's per-config lock (now
`/var/lib/jen-kea-helper/locks/<hash>.lock`, plus, for this one build, the older `<config>.jen_lock` beside the config) and gave up for this tick: some other process holds it - usually a hung
`kea-dhcp4 -t`. Find it with `sudo fuser -v` on the file the message names; the next tick retries by itself, and a hung process that is the daemon's own is the thing to deal with.

**`symlink` from the helper (v5.69.0-beta.1, helper build 18).** A config, state, log or TLS path is a symbolic link (or not a regular file), and the helper no longer follows one. Look at who made
it; replace it with the real file, then try again. `install-tls` says the same when `/etc/kea/tls` or the service's directory is a link.

**"The Kea host's investigation state file cannot be trusted" (v5.68.0-beta.31, helper build 17, `bad-state`).** A file exists at `/var/lib/jen-kea-helper/investigation-dhcp4.json` and the helper cannot read
it as its own record (not valid JSON, unreadable, not a record this helper wrote). Nothing is known about the session it describes, so Health fails and turning logging on is refused; the helper
never reports this as "no session" and never overwrites it. Look at the file; if it is a stale or damaged record, remove it (`sudo rm /var/lib/jen-kea-helper/investigation-dhcp4.json`) or run
`sudo jen-kea-helper --self-restore --now` on that host - Jen's own sweep also restores the logger at the deadline. If the `kea-dhcp4` logger is still at DEBUG after that, press **Investigation → Turn off**. When Jen's own path ends a session whose host record was unreadable, Jen drops the entry and Health goes green while the unreadable file is still on the host; Jen reports it again at the next turn-on, which is refused until the file is removed, so remove it (`sudo rm /var/lib/jen-kea-helper/investigation-dhcp4.json`) once the logger is back.

**"A change of ... is live and its file write waits" (7.0.0-beta.4, Live API with SSH).** The daemon took a change and the file on the Kea host has not been written, because `config-write` would render the daemon's configuration over the file and the file is not the one the change was planned over (a hand edit made since - the sentence prints the file's time and the daemon's last load). Nothing was overwritten, the edit is in Config history, and the change's record - which carries the sha256 of the file the Plan proved - stays on the card with **Settle it now**. The result line reads "live in the daemon on <host>, not yet in its file:", never "failed": the change stands. Restart Kea on that host (it loads the file; the pending change then reads as unresolved and is resolved from Config history), or press **Record consent** on the Live API panel with *The config file has an edit the daemon never loaded; discard it* ticked to overwrite it. A record an earlier release wrote carries no sha: "the file cannot be proved against the file this change was planned over" - tick the box beside **Settle it now** to keep what the daemon runs, or restart Kea there to run the file instead of the change, then **Settle it now** (from 7.0.0-beta.9 the box is named first: a row a rollback left behind wants the daemon's state kept, and the restart would reload the change the rollback undid; from 7.0.0-beta.10 a rollback leaves no such row - one whose file cannot be proved is refused before anything is sent, and the daemon and its file both keep the change: "nothing was sent - the daemon and its file both keep the change this rollback would have undone", with Config history the way back). A card that prints "its record could not be finished" means the change is live and its file written but the database refused the row's last update: press **Settle it now** or make the next change: Jen asks Kea to apply the configuration it shows once more and finishes the record when Kea accepts it. From 7.0.0-beta.7 the sentence names both ways out when the file was edited by hand after the change stopped: restart Kea (or `config-reload`) to run the file and drop the change, or tick the box beside *Settle it now* on the server's Write mode card to keep the change - the file's edit is recorded in Config history first. If the sentence says the file "cannot be proved against the file this change was planned over", the change was recorded by a release before 7.0.0-beta.5; from 7.0.0-beta.8 the box beside *Settle it now* works for it as well (the file as it stands is kept in Config history first). From 7.4.3 **Settle it now** asks the file before it sends anything to Kea: a file the write would be refused over stops the settlement, the line says why, and nothing is sent.

**"No way to see Kea's restore" (v5.68.0-beta.31, helper build 17, `no-evidence`).** The arm is refused when the helper could not later prove a restore: the daemon has no control socket the helper can reach
(`control-socket` missing, or only a socket with `socket-type: http` on a non-local address) *and* no readable log file (Kea logging to syslog or stdout). Add a local unix `control-socket` to the
Kea config (the Kea packages' default), or log to a file, then try again. Nothing was changed on the host.

**"The Kea host reports an unresolved investigation session Jen does not recognize" / "needs hand" (v5.68.0-beta.30, helper build 16).** The host's record under `/var/lib/jen-kea-helper/investigation-dhcp4.json`
is authoritative: Jen will not arm over a session it did not start (a second Jen, a Jen restored from an older backup, a hand edit). It restores itself at its deadline; to end it now run
`sudo jen-kea-helper --self-restore --now` on that host. `needs_hand` means ten restore ticks in a row could not be confirmed from Kea's own log - read `last_error` in that file (usually
"Kea refused the restored config: <Kea's line>", a log path Kea does not write to, or a Kea that never restarted), fix it, and run the same command. "Restoration timer is not active": press
**Settings → Kea → SSH → Check** or wait a minute - Jen asks the helper to start the timer again (`investigation-timer`); `systemctl list-timers jen-kea-investigation.timer` shows it.
Build 17 is required (it verifies the restore from the daemon's own answer); press **Update helper** if Jen says the helper is older.

**"The Kea host helper on <host> must be build 18 or later" when turning investigation logging on (v5.68.0-beta.29).** Investigation logging now needs the helper's self-restore: Jen arms a systemd timer on the Kea host (`jen-kea-investigation.timer`, running `jen-kea-helper --self-restore` as root) so the host puts the logger back at the deadline without Jen. A helper older than build 15 cannot, a host without systemd cannot (the arm answers `timer: none` and Jen reverts the file), and the legacy `sudo python3` path has no such op. Press **Settings → Kea → SSH → Update helper** (from v6 that needs no grant), then try again. Nothing was changed on the host when this is refused. To see what the host holds: `sudo cat /var/lib/jen-kea-helper/investigation-dhcp4.json` (its `last_error` is what the Health row shows); to run its restore by hand: `sudo jen-kea-helper --self-restore --now`; `systemctl list-timers jen-kea-investigation.timer` shows the timer. The legacy-grant fallback has no engine for these ops.

The build-19 ops (`config-write-check`, `allow-config-write`, `deny-config-write`) have no legacy engine: without the helper (or with one older than build 19) the card says to press Update helper. **Build 20 (7.0.0-beta.2)**: the timer's re-verify after a restore acts only on the marker of the session its record is of (a new session's marker is not put back), and those three ops answer `not-allowed` when `service` disagrees with the name of Kea's own file (`kea-dhcp4.conf` is `dhcp4`); a custom file name is not refused. If a turn-on said logging went on and then was off while the host showed armed (the beta.1 race), press Update helper to build 20. **Build 21 (7.0.0-beta.3)** changes no op and no sudoers line: the helper's basename wall (a `.conf` name) and its state-file wall are FULL matches, so a path that ends in a newline - one trailing byte, which a `$`-anchored pattern let through - is refused. Nothing depends on it to work; press Update helper to move a host from 20 to 21. **Build 22 (7.0.0-beta.5)** adds one op, `config-loaded` (no sudoers line): `read-config`'s answer plus the file's modification time, the host's own clock and the daemon's `status-get` (`uptime`, `reload`). A Live API server whose card says "the daemon's own load time needs helper build 22" has a host below it: press Update helper, or restart Kea there so the file is the daemon's own - until then only a file Jen itself rendered (or the one a change was planned over) is accepted, and a hand edit is refused with the Update-helper sentence. **Build 23 (7.4.0-beta.3)** adds no op and no sudoers line: `config-loaded` asks the control socket of the SERVICE's own section (`Dhcp6` for a kea-dhcp6.conf, where build 22 looked for `Dhcp4` only and answered `daemon: null`) and reads a credential file as the account of that service's unit. A kea-dhcp6 block of the Write mode card that says "needs helper build 23" has a host below it: press **Update helper**. The legacy `sudo python3` path has no engine for `config-loaded`.

**Investigation logging of kea-dhcp6 on the Kea host (helper build 24, 7.4.0-beta.4).** kea-dhcp6 has its own record on the host, `/var/lib/jen-kea-helper/investigation-dhcp6.json`, beside kea-dhcp4's `investigation-dhcp4.json`, and everything said above about that file holds for each of the two by itself: `sudo cat` shows what the host holds for that daemon, a record that cannot be read is `bad-state` for that daemon only (the next daemon is still put back at its deadline), and `sudo jen-kea-helper --self-restore --now` restores both. A helper older than build 24 answers `not-allowed` for kea-dhcp6: press **Update helper**. `no-evidence` at the arm means the kea-dhcp6 file gives the helper nothing to prove a restore by: no control socket with a full path under `/run/kea`, `/var/run/kea` or `/tmp` (or an HTTP one on a local address) in `Dhcp6`, and no log file under `/var/log/kea`. The configuration ISC's package ships is like that (it logs to the journal and names its socket `kea6-ctrl-socket` with no directory). A restore the helper could not confirm says which daemon's own line refused it (`DHCP6_DYNAMIC_RECONFIGURATION_FAIL`, `DHCP6_CONFIG_LOAD_FAIL`); fix that daemon's file and run the command above. The legacy-grant fallback has no engine for these ops.

**A daemon that was stopped during a session is still stopped after the deadline (helper build 25, 7.4.0-beta.4).** That is the helper's doing and it is meant: when the deadline comes (or logging is turned off) and the daemon's unit is `inactive` or `failed` with no process of that daemon on the host, the helper restores the configuration file and starts nothing. `sudo cat /var/lib/jen-kea-helper/investigation-dhcp4.json` (or `-dhcp6.json`) shows `"how": "nothing"`, `"evidence": "not-running"` and `"unit_state"` with the word systemd had for the unit. Jen shows the session as restored and says the daemon was not running and was left stopped. Start the daemon when you want it (`sudo systemctl start isc-kea-dhcp4-server`): it reads the restored file. If `unit_state` is `failed`, the daemon ended by itself during the session; `journalctl -u isc-kea-dhcp4-server` says why. A helper at build 24 or older restarted the unit here, which started a daemon its operator had stopped: press **Update helper**.

**"the unit ... is not running and was not started; a process of kea-dhcp4 that is not the unit's may run on this host" in a host record's error (helper build 26, 7.4.0-beta.4).** The daemon's unit is stopped and the helper could not say that no daemon runs: a process of the daemon's binary exists that systemd did not start (somebody ran it by hand), or the host's processes could not be listed. The file IS restored; nothing was started (the restore's one restart is `systemctl try-restart` since build 26, which does nothing to a stopped unit). Stop the process that was started by hand, or start the unit; then Turn off, or the next tick, closes the session. With build 25 this case ended in `systemctl restart`, which started the unit beside the hand-run process. The same build closes a session whose unit was masked or removed and has no process (build 25 repeated "no Kea unit was found on this host" for it), and no longer puts the logger back early when a session was extended while the timer waited for the config lock. On a host with the legacy grant only there is no timer, and Jen's own restart there is described under "nothing was restarted" below.

**"nothing was restarted ... The restore is not proved" after turning investigation logging off (7.4.0-beta.5).** The configuration file is restored, but the Kea host did not say that the daemon's unit is running (it is stopping or starting, or the question got no answer), and a restart would start a daemon somebody stopped. On the Kea host run `systemctl status isc-kea-dhcp4-server` (`kea-dhcp4-server` on the distribution's package; `kea-dhcp6` for IPv6). If it runs, `sudo systemctl try-restart` it and press Turn it off; if it is stopped, leave it stopped or start it when you want it: it reads the restored file. Jen also asks again every minute and finishes by itself once the host answers. A session whose daemon Jen cannot see at all, and that nothing will ever prove, is let go with **Forget** on the Servers page from an hour after its deadline; the Turn off message says from when. On a host with the legacy grant only, kea-dhcp4 is never restarted by this step (the documented line grants `systemctl restart` alone for it): install the helper.

**"ended outside this Jen" in the audit log after an investigation session (7.4.1).** The configuration file no longer carried the marker of the session: a second Jen that manages the same Kea turned it off, or somebody put the file back by hand. Jen does not arm the Kea host over such a file. It looks at the daemon, has it re-read the file if it still runs the DEBUG level, and lets the session go.

**"systemd says the unit of kea-dhcp4 is inactive, and a process of kea-dhcp4 runs on the Kea host all the same" (helper build 27; these words from 7.4.1).** The unit of this server's daemon is stopped, and the host has a process of that program. The helper reports any such process: it does not ask which unit or container it belongs to. It can be this server's daemon, started by hand, or a second kea-dhcp4 that has nothing to do with it (an instance under its own unit, or a Kea inside a container, whose process the host lists too). Jen restarts nothing and starts nothing, keeps the session open and shows Health amber. On the Kea host, `ps -o pid,unit,args -C kea-dhcp4` (`kea-dhcp6` for IPv6) shows the unit of each such process. If it is this server's daemon, restart it the way it was started: it reads the restored file. If it is a second one, leave it. If this server's daemon stays stopped on purpose, press **Forget** on the Servers page (from an hour after the session's deadline), or start the unit, which reads the restored file. Do not stop a process to close the session. A host at build 26 or older cannot report this; press **Update helper**.

**"helper-exception: ...", "did not finish in 30 s and was stopped", "did not finish in 60 s" or "the config lock could not be taken" in a host record's error (helper build 25).** One step of that daemon's restore failed in this tick, and the timer tries again within a minute: an error the helper did not foresee in that daemon's record or file, a `kea-dhcp4 -t` or `kea-dhcp6 -t` that did not answer in 30 seconds, a `systemctl restart` that did not return in 60, or a configuration lock another operation held for more than 20 seconds. The record of the host's next daemon is not held up by it: each record is worked by itself, the most overdue first, and the slow steps come last. After ten failed ticks the record says `needs_hand`; fix what the error names and run `sudo jen-kea-helper --self-restore --now`.

**"the config is not valid JSON" in a host record's error after a comment was added to the Kea file by hand.** Kea reads `//`, `#` and `/* */` comments; the helper's restore reads the file as plain JSON and cannot (build 25 included). The logger stays where it is until the comment is taken out: remove it and run `sudo jen-kea-helper --self-restore --now` on the host, or turn logging off in Jen, whose own write of the file goes the same way. A file Jen wrote has no comments, so this needs an edit by hand during a session.

**The logger went back more than a minute after the deadline.** The host's timer looks once a minute, so a logger is back within two minutes of its deadline. A timer unit written by helper build 24 or older could slide a further minute (systemd's default accuracy); build 25 writes `AccuracySec=1s` into it the next time logging is turned on.

**"the Kea host would have no way to see whether kea-dhcp6 re-read its file" when turning investigation logging on for kea-dhcp6 (7.4.0-beta.4).** The helper refused to arm its self-restore (`no-evidence`, the paragraph above), Jen put the file back and nothing was turned on. Give kea-dhcp6 one of the two on that host and try again: a log file (an `output-options` entry of its `kea-dhcp6` logger whose `output` is a file under `/var/log/kea`), or a control socket with a full path (`control-socket` in `Dhcp6` with `socket-type` `unix` and a `socket-name` under `/run/kea` or `/var/run/kea`). **"Investigation logging for kea-dhcp6 needs IPv6 switched on in Jen"**: switch IPv6 on under Settings → Kea → Kea6 Control Plane; a kea-dhcp6 session that is already on is shown and put back whatever that switch says. **"must be build 24 or later to turn investigation logging on for kea-dhcp6"**: press Update helper for that host; kea-dhcp4 on the same host is not affected. **"is Read-only in Jen"**: turning logging on writes the daemon's file, which a Read-only server does not allow for either daemon; a session that was on before the server became Read-only is still put back by the host. **By hand, for kea-dhcp6**: the steps of item 5 below with `kea-dhcp6.conf` and the `kea-dhcp6` entry of `Dhcp6` → `loggers`; `sudo jen-kea-helper --self-restore --now` restores every session the host holds, and if the restore leaves `loggers` empty, delete the `loggers` key (Kea does not start on an empty list).

**What a restore of investigation logging does under the legacy grant.** Turning logging on needs the helper, so this is only for a session still open on a host that has lost it. Jen restores the file and asks Kea to reload over its API. When the reload does not take, Jen asks `systemctl status` of the daemon's unit and sends `systemctl try-restart`, which starts nothing that is stopped, to a unit that runs. The documented line grants both for kea-dhcp6 (`systemctl *`) and neither for kea-dhcp4 (`systemctl restart` alone): sudo refuses, kea-dhcp4 is not restarted, and the session stays open as not proved. Install the helper, or on the host run `sudo systemctl try-restart isc-kea-dhcp4-server` (`kea-dhcp4-server` on the distribution's own package) and press Turn it off.

Legacy grant: the old `python3` = root file is `/etc/sudoers.d/jen-kea`. Jen
needs it for one run to install the helper, and — below helper v6 — for one
more run to reach v6; after that, press **Remove legacy grant** in Settings →
Kea → SSH (it refuses unless the helper's own sudoers file is valid), or run
`sudo rm -f /etc/sudoers.d/jen-kea`. From v6 on, updates are verified by
signature and never need this grant again — use the collapsed **Grant or
revoke the legacy root path by hand** box on the same card only for a fresh
install or the v5→v6 hop; Jen never grants itself root otherwise. Full
details: **Admin Guide → Kea host helper**. A host still on this legacy path never
had the ISC-package binary-ownership problem ("kea-dhcp4 is not installed on
this server" although it is — see above); a helper build 7–9 does, and Update
helper fixes it. (`/etc/sudoers.d/jen`, no `-kea`,
is a DIFFERENT file — Jen's own self-update grant on the Jen box before 7.1.0,
which an upgrade removes; it was never anything Kea-side.)

**"No legacy python3 grant" even though the grant is definitely there
(v5.65.13).** The old one-shot probe couldn't tell a missing line apart
from sudo refusing a correct one for an unrelated reason. Press **Test
legacy grant** (next to Check) to see exactly what sudo said without
attempting an install. Three causes, in order of likelihood:
1. **A later `/etc/sudoers.d` file overrides it** — files are read in
   filename order, last match wins per command; sudo says *"a password
   is required"*. Diagnose with `sudo -n -l` (never `-n -l
   /usr/bin/python3` — see the Admin Guide's *Legacy grant* section for
   why that specific form lies).
2. **`Defaults requiretty`/`use_pty`** on a hardened box — sudo without
   a PTY says *"sorry, you must have a tty to run sudo"*.
3. **Wrong host** — the grant was pasted on the Jen box instead of the
   Kea box, or vice versa. The SSH card's own **user@host** names
   exactly who Jen probed as.

**Signed helper update refused (v5.66.0).** Only reachable on a host
already at helper v6 or newer — pressing **Update helper** there needs
no sudoers grant at all, since the helper's own `update` op verifies
the new file itself before installing it. The flash names which check
failed:
- *"refused the signature"* — the release's own signature didn't
  verify. This points at the **release**, not the host: a corrupted
  download, or (very unlikely) a signing problem in `release.yml`. A
  by-hand install is never offered here (v5.66.0-beta.7, Q109) — the
  identical signature would fail there too. Retry once a newer release
  is out; if it persists, please report it.
- *"no signature available"* — Jen itself couldn't fetch a signature to
  send (no local `jen-kea-helper.sig`, and the GitHub fetch failed —
  usually a network issue on the Jen host). Retry, or copy the helper by
  hand with the command the flash gives you — it works fully offline
  too, straight from a tarball install's own two files.
- *"no ssh-keygen"* — the Kea host is missing `openssh-client` (or its
  distro's equivalent); `ssh-keygen -Y verify` has nothing to run.
  Install it there (`sudo apt install openssh-client` on Debian/Ubuntu,
  `apk add openssh-keygen` on Alpine) and press the button again.
- *"not older than this release's helper"* — a benign race: the host
  already reports a version and build at or above what Jen just tried
  to send (shown as a warning, not an error). Nothing to do.
- *"candidate didn't check out"* (v7+, from `unparseable`,
  `preflight-failed` or `postflight-failed`) — the helper verified the
  signature but refused to install: it couldn't find a `HELPER_VERSION`
  / `HELPER_BUILD` line in the signed file, the candidate failed a
  self-check before being installed, or the installed copy failed that
  same self-check right after — in which case the helper has already
  restored the previous file from its own `.prev` backup, so the host
  is never left without a working helper. This points at a bad build
  reaching `release.yml`, not at anything on the Kea host; report it.
- *"no helper to update"* (build 8+, from `not-installed`) — there is no
  regular file at `/usr/local/sbin/jen-kea-helper` for `update` to
  replace (an unusual state; the running copy normally IS that file).
  `update` only ever replaces an installed helper — install one first
  with the by-hand command the flash gives you.
- *"failed to update AND failed to roll back"* (build 8+, from
  `rollback-failed`) — the only signed-update failure that is a real
  incident: the newly-installed candidate failed its postflight check
  AND restoring the previous helper from its `.prev` backup also failed
  (disk full, permissions changed mid-flight). The flash names both
  paths. SSH to the Kea host directly and check which of the two —
  `/usr/local/sbin/jen-kea-helper` (may be the broken candidate) and
  `/usr/local/sbin/jen-kea-helper.prev` (the old, working bytes) — is
  usable, then `sudo cp` the working one back into place by hand
  (`sudo chown root:root`, `sudo chmod 0755`).

None of these except `rollback-failed` touch anything on disk beyond a
verified, working helper — a host that fails a signed update for any
other reason stays on its current, working version rather than silently
reopening the `sudo python3` grant requirement.

### "kea-dhcp4 is not installed on this server" although it is (helper build 7–9 on a Kea from ISC's packages, fixed in build 10)

ISC's own deb packages install `/usr/sbin/kea-dhcp4` owned by the Kea service account (`ls -l /usr/sbin/kea-dhcp4` shows `_kea _kea`, mode
`-rwxr-x---`), not `root:root`. Helper builds 7 through 9 required `root:root` of every binary they run, so on such a host the helper answered
`missingbinary` and Jen worded it "…is not installed on this server — install it and try again". **Every operation that checks a config first failed
that way: a subnet, option, class, DDNS or investigation-logging change; "Config test passed" never appeared** — from 5.66.0-beta.2, so stable 5.66.0 and
5.67.0 are affected. A host with no helper at all (the legacy `sudo python3` path) was not. Fix: **Settings → Kea → SSH → Update helper** on that host
(helper build 10 runs `kea-dhcpX -t` as the daemon's own account, and trusts the binary when that account owns it as a regular file nobody else can write).
If it still refuses, the message now says why: *"kea-dhcp4 is present but the helper will not run it: is owned by alice, not a system account and not the
daemon's user — update the helper (build 10 or later) / fix the ownership"* — the binary is writable by group or other, is a symlink, or is owned by an
ordinary user; `sudo chown _kea:_kea /usr/sbin/kea-dhcp4 && sudo chmod 0750 /usr/sbin/kea-dhcp4` (the ownership the package ships) or `root:root 0755` are
both accepted. Health Center's "Kea host helper installed" row names a host on an old build with an ISC-packaged Kea.

**The config check fails for a unit with `Group=` or `SupplementaryGroups=` (fixed in helper build 11).** A Kea whose systemd unit sets a group (the
usual reason is TLS material readable through a group) started fine and still failed Jen's *Config test*: build 10 ran the check as the account's
primary group with no supplementary groups. Press **Update helper**: build 11 runs it with the unit's own `User=`, `Group=` and
`SupplementaryGroups=`. If the message says *"its unit names the group 'x', which does not exist on this host"*, the unit refers to a group the host
lacks (`getent group x`): create it or fix the unit, and Jen will not guess. Build 11 also writes the check's copy of the config (it carries the database
credentials) `0600`, owned by the account that runs it, where build 10 wrote it `0644`.

**The config check passes but Kea will not start with the same config (fixed in helper build 12).** Build 11 checked a config as root whenever the Kea
binary was owned by `root:root`, even when the unit says `User=_kea`: a certificate, key or directory only root could read made the check pass for a Kea
that then failed as `_kea`. Press **Update helper**: build 12 resolves the unit's account first and runs the check as it (numeric `User=` included, with its
`/etc/group` memberships and `SupplementaryGroups=`). If the Servers page now says *"its unit runs as User=x, which is not an account on this host"*,
`getent passwd x` finds nothing: create the account or fix the unit — Jen will not run the check as root in its place.

**Kea cannot read `server.key` after a TLS install, or `kea-dhcp4.conf` is unreadable by Kea (fixed in helper build 14).** A unit with `Group=` or a numeric `User=` got a key
whose group came from a simpler lookup than the one validation used, and a brand-new config was created world-readable (`0644`). Press **Update helper**: build 14 uses the one
account lookup for both, creates a new config `root:<Kea's group>` `0640` (or `root:root` `0600` when Kea runs as root), and a TLS install replaces `ca.crt`, `server.crt` and
`server.key` together or not at all. If the Servers page says *"its unit runs as User=x, which is not an account on this host"*, `getent passwd x` finds nothing: create the account or
fix the unit.

**A failed Author Kea Config left a new file on a server (helper build 13).** Authoring writes every server or none: if a later server fails, the
earlier ones are put back, and a server that had no config file before is put back by removing the file Jen wrote. That removal is the helper's
`remove-config` op (build 13), and since 5.68.0-beta.16 authoring refuses to start unless every server has it (*"Author Kea Config needs the Kea host helper at build 13 or
later ... press Update helper on ..."*), so a rollback fails only when the server itself is unreachable at that moment: the Servers page then shows a *rollback failed*
banner naming the server and the file - delete it by hand (`sudo rm /etc/kea/kea-dhcp6.conf`) and run the authoring again. Nothing about Jen's own subnet record changes
on a failed run, and if Jen cannot record it, every server is put back.

**Preview & Validate says a config file already exists, and Write refuses (helper build 13 and the authoring change in 5.68.0-beta.15).** *Overwrite*
replaces the file you previewed, not whatever is there: tick it, preview again, then write. *"changed since you previewed it"* means the file on that
server changed after the preview - run the preview again.

### Permission denied on kea-dhcp4.conf

```
PermissionError: [Errno 13] Permission denied: '/etc/kea/kea-dhcp4.conf'
```

The SSH user needs the helper's sudoers line (or, on the legacy path,
the `/usr/bin/python3` grant). On your Kea server:
```bash
sudo cat /etc/sudoers.d/jen-kea-helper   # the one-line helper grant
sudo cat /etc/sudoers.d/jen-kea          # the legacy fallback, if still present
```

The complete line sets are in the **Admin Guide → Kea host helper**. (Helper build 11: the legacy `sudo python3` path never ran the
helper's `-t` check and is unchanged, including at build 12; a host on the helper validates a config with a `0600` copy owned by the account the unit
names.)
Validate after editing:
```bash
sudo visudo -c -f /etc/sudoers.d/jen-kea-helper
```

### SSH key permission denied

```
Load key "/etc/jen/ssh/jen_rsa": Permission denied
```

Fix permissions:
```bash
sudo chown www-data:www-data /etc/jen/ssh/jen_rsa /etc/jen/ssh/jen_rsa.pub
sudo chmod 600 /etc/jen/ssh/jen_rsa
```

### Known hosts error

```
Could not create directory '/var/www/.ssh'
```

This means an older version of Jen was deployed. The current version uses `/etc/jen/ssh/known_hosts`. Re-run the installer to update.

---

## Telegram Alerts Not Working

**Test manually from your Jen server:**
```bash
curl -s "https://api.telegram.org/botYOUR-TOKEN/getMe" | python3 -m json.tool
```

If this returns `"ok": true` but messages aren't arriving:

1. Verify chat ID is correct — message `@userinfobot` on Telegram to confirm
2. Check your bot hasn't been blocked — send a message to your bot first to initiate the conversation
3. Check that "Enable Telegram alerts" is checked in Settings and saved

**Test the send directly:**
```bash
curl -s "https://api.telegram.org/botYOUR-TOKEN/sendMessage" \
  -d "chat_id=YOUR-CHAT-ID&text=test"
```

---

## HTTPS Certificate Issues

### Certificate not applying after upload

Check Jen restarted successfully:
```bash
sudo systemctl status jen
sudo journalctl -u jen -n 10 --no-pager
```

If auto-restart failed, restart manually:
```bash
sudo systemctl restart jen
```

### Browser shows "Not Secure" despite certificate

For ZeroSSL certificates, the CA bundle is required for browsers to trust the chain. Ensure you upload all three files (certificate, private key, and CA bundle) — not just the certificate.

### Certificate format error

```
Invalid certificate file — does not appear to be a PEM certificate
```

Jen requires PEM format (base64 text starting with `-----BEGIN CERTIFICATE-----`). If you have a DER format (binary) certificate, convert it:
```bash
openssl x509 -inform DER -in certificate.der -out certificate.crt
```

---

## Lost Admin Password

Reset directly in the Jen MySQL database:

```bash
mysql -u jen -p -h YOUR-DB-SERVER jen -e \
  "UPDATE users SET password=SHA2('newpassword',256) WHERE username='admin';"
```

Replace `newpassword` with your desired password. Log in with `admin` / `newpassword` and change it immediately.

---

## MFA / Authenticator App Stopped Working After a Restore or Migration

Since v5.4.0 the TOTP secret behind each authenticator app is encrypted
at rest with a key stored at `/etc/jen/mfa_key` — **not** in the
database and **not** in database exports. If you restore a Jen database
export onto a different machine, or migrate the database to a new
server, without also copying `/etc/jen/mfa_key` across, the existing
authenticator enrollments can't be decrypted and TOTP codes will be
rejected.

This fails safe, not open — affected users are not bypassed. Recovery:

- **The user still has backup codes** — log in with one of those, then
  re-enroll the authenticator (Settings → Security), which writes a
  fresh secret under the new key.
- **An admin resets the user's MFA** — Users → edit user → reset MFA,
  then the user re-enrolls.
- **Best: copy the key from the old host** before decommissioning it:
  `scp old-host:/etc/jen/mfa_key new-host:/etc/jen/mfa_key` (then
  `chown` it to the Jen service user, `chmod 600`), and restart Jen.

A brand-new install generates its own `/etc/jen/mfa_key` on first run.
`/etc/jen` is preserved across in-place upgrades, so a normal
`sudo ./install.sh` upgrade is unaffected.

---

## Passkeys: the prompt never appears, or "This browser can't create a passkey here" (v5.31.0)

WebAuthn only runs on a *secure context*: an https page, or `http://localhost`. On plain http over a LAN address the browser refuses before Jen is even asked, so the Add-a-Passkey card hides its form and says so; the Passkey tab at login shows the same note. Fix: upload a certificate (Settings → Security) or terminate TLS at a reverse proxy listed in `[server] trusted_proxies`.

**"The passkey could not be verified"** right after enrolling, or for every user at once, usually means the address changed: the relying-party id is the hostname of the page (`jen.lan`, not `jen.lan:8443`, not `10.0.0.5` if users type the name). Behind a proxy, the proxy must forward the original `Host` header. Passkeys enrolled under the old name are invalid under the new one — users enroll again (a superadmin's Reset MFA on the Users page clears the stale ones).

**"The passkey challenge expired — start again"**: more than five minutes passed between the two halves of the ceremony, or the page was reloaded in between. Click the button again.

**A user is locked out of passkeys**: failed assertions count toward the same 10-attempt / 15-minute MFA lockout as codes; wait it out, or use a backup code.

## "You are running the latest version" on the beta channel, but a newer stable exists (v5.32.0)

Check the two version numbers. A box on `5.33.0-beta.2` that is told it's current when stable is `5.33.0` is *not* current — but a box on `5.34.0-beta.1` told the same thing while stable is `5.33.0` is: the beta it runs is already newer than any stable release, and switching the channel to stable never downgrades. It will be offered `5.34.0` when that is promoted. If you genuinely want back on a stable build that is older than the beta you're running, that's a manual reinstall of that release's tarball (Upgrading Jen → Rolling back by hand), not something the updater does.

**"No usable release found for the beta channel"** in `journalctl -u jen-update.service` means every release GitHub listed was a draft or had a tag outside Jen's version grammar (`X.Y.Z`, `X.Y.Z-beta.N`, `X.Y.Z-rc.N`). A mistyped tag is ignored on purpose rather than installed.

**The Releases page on GitHub lists out of numerical order** — on a day with several betas, `beta.9` can appear above `beta.12`, because GitHub compares the number after `beta.` as text within a day's releases. Every date and id is in order, nothing is wrong with the releases, and the order is not something this project can change on github.com: the Tags page, the README's version badges (which sort by version) and the in-app updater (which keys on the parsed version, never on the list's order) are the ones in order.

## Locked Out (Rate Limiting)

If you've locked yourself out and can't log in:

**Option 1 — Wait for the lockout to expire** (default 15 minutes). This works only while Lockout Duration is above 0. A lockout of 0 minutes lasts until it is cleared: waiting does not end it and neither does a restart.

**Option 2 — Ask an administrator who can still log in** to press **Settings → Access & Security → Login Rate Limiting → Clear All Lockouts**. It deletes every failed attempt and ends every permanent lockout, and the page says how many of each. The same card shows how many permanent lockouts are in force.

**Option 3 — Clear lockouts via MySQL.** Two tables: `login_attempts` is the rolling count, and `login_lockouts` (since 7.0.0) holds the permanent lockouts. Deleting the first alone does not end a lockout of 0.
```bash
mysql -u jen -p -h YOUR-DB-SERVER jen -e "DELETE FROM login_attempts; DELETE FROM login_lockouts;"
```

**Option 4 — Disable rate limiting temporarily:**
```bash
mysql -u jen -p -h YOUR-DB-SERVER jen -e \
  "INSERT INTO settings (setting_key, setting_value) VALUES ('rl_mode','off') \
   ON DUPLICATE KEY UPDATE setting_value='off';"
```

Re-enable after logging in via **Settings → Access & Security → Login Rate Limiting**. Turning the check off does not delete a permanent lockout: its row counts again when the mode comes back, so press Clear All Lockouts before you re-enable.

---

## A database migration or a Kea import refuses (v5.67.0-beta.13)

These are refusals, not failures: nothing was written, and each message says what to change.

- **"The target database already has …"** (Jen migration) — a Jen migration creates tables and never replaces or merges into one that exists. Point it at an empty database, or drop those tables on the target yourself first.
- **"No table was selected …"** (Jen migration) — nothing was ticked, or none of the names is one of Jen's. Select at least one table (nothing selected used to be treated as "everything").
- **"The target (…) is not an initialized Kea database"** (Kea migration) — Jen copies data only and never creates Kea's schema. On the new server run `kea-admin db-init mysql -h … -u … -p … -n <database>`, then migrate.
- **"… the major versions must match"** — the target's `schema_version` major differs from the source's. Initialize the target with the same Kea major as the source (or upgrade it with `kea-admin db-upgrade` first), then migrate.
- **"The target is missing …"** — the target is initialized but lacks one of the tables being migrated; it is usually an older or partial schema. Re-run `kea-admin db-init` or `db-upgrade` on it.
- **"Kea migration failed — the target was rolled back"** — usually a collision: the target already has a reservation with the same `host_id` (or the same identifier in the same subnet) as one being copied. Nothing on the target changed. Migrate into an empty initialized database, or export and import instead, which merges host by host.
- **"… the database did not confirm the commit, so the outcome is not known"** (either migration, 7.2.1) - the target did not answer the final commit. The rows may all be there or none of them; Jen sent nothing afterward and removed nothing. Look at the target's tables, then empty them (Kea) or drop them (Jen) before migrating again, or keep them if they are complete.
- **"Migration failed and the tables it created on the target could not be removed: …"** (Jen migration, 7.2.1) - the migration failed and the connection to the target was gone before Jen could drop what it had created. Drop the named tables on the target, then migrate again.
- **"Import aborted and rolled back — hosts row 12 …"** (Kea import) — row 12 of that table was refused by the database (a foreign-key or type error, or a value too long); the message never shows the value. Nothing was imported. A line that says "skipped" in an import summary now always means a duplicate in skip mode.

---

## A Jen import is refused, fails or rolls back (v5.67.0-beta.14)

- **"Cannot read file: not a Jen export: …"** — the upload is not a Jen export, and the sentence says why (the top level is not an object, a table is not a list, `format` is newer than this Jen reads, …). Nothing was touched. Re-export from Settings → Databases → Export; a file edited by hand or produced by a script must keep the `{"data": {…}, "_meta": {…}}` shape. gzip and plain JSON are both accepted.
- **"Replacing users on its own would leave … pointing at records that no longer exist"** — a replace restore of a parent table needs its dependents ticked (multi-factor, passkeys, saved searches, dashboard layouts, API keys for `users`). Tick them, or restore the whole file. Nothing was changed.
- **"The import failed and was rolled back"** — a table refused a row, or a plugin could not migrate or load its data. The database was put back from the snapshot taken first; the server log names the table. Fix the cause (a file from a much older or newer Jen, a plugin out of date) and import again.
- **"…putting the database back did not complete"** — a replace import failed and so did the automatic rollback. The message names a `pre-import-<time>` folder under the backups directory; its `jen_db.json.gz` is a full export taken just before the import. Fix what the server log names, then import that file with Replace.
- **"Could not take the safety snapshot"** — replace mode will not run without one. Check that the backups directory is writable and has free space roughly the size of the Jen database.
- **A merge result says `N added, M skipped`** — M rows were left out because the same key was already in the table (or the database refused them). The file's row count is not what merge reports.
- **A plugin's data is not on the new box after a restore** — the plugin's code was not installed when you restored, and Jen never creates a table from a file. The restore output names the plugin; its data is still in the backup. Install the plugin (Settings → Plugins), then restore again.

---

## The IPv6 Reservations list says "Not read." or "reservations in its configuration file are not shown" (7.4.0-beta.1)

**Symptom.** With IPv6 switched on, the IPv6 view of Reservations shows **Not read.** and a sentence, or lists reservations under the line "kea-dhcp6 did not answer, so reservations in its configuration file are not shown.", and the Reserved figure of the IPv6 cards on the Dashboard and Subnets is a dash that carries the sentence. **Cause.** From 7.4.0-beta.1 IPv6 reservations are read wherever kea-dhcp6 keeps them, and no install needs Kea's MySQL database for them (the sentence "IPv6 reservations need Kea's MySQL database in this release" is gone). The configuration file's reservations always come from kea-dhcp6 itself (`config-get`), and so do a hosts database's where `[kea6_db]` names no host or says `reservations = no`. The sentence says which read failed: "kea-dhcp6 did not answer" (the daemon is stopped or the Kea6 address under Settings, Kea is wrong); "Kea's reservation commands are not loaded in kea-dhcp6" (its configuration names a hosts database and has no `libdhcp_host_cmds.so` in `hooks-libraries`; each daemon loads its own); "has no address to send to" (set the Kea6 address); a password Jen was not given for `[kea6_db]` (enter it under Settings, Kea). **What to do.** Fix what the sentence names. While the file's reservations are not shown, Add, Edit, Delete, the bulk delete and the CSV export and import refuse with the sentence: a reservation Jen cannot see may hold the address. **A reservation shows "shadowed by the file".** kea-dhcp6 has the same client in the same subnet in its configuration file and in its hosts database, and answers from the file; delete one of the two. **An edit said "Kea refused the change and removed the reservation; Jen could not put it back".** Kea's update is a delete and an add; the add was refused (most often an address another reservation in the database holds) and so was putting the old one back. The message prints what the reservation held: add it again.

---

## The IPv6 Leases list says "Not read." (7.4.0)

**Symptom.** The IPv6 view of Leases (or Devices, the Investigation page, or an IPv6 card on the Dashboard or Subnets) shows **Not read.** and a sentence, and no count. **Cause.** The read could not be made, and Jen does not show a read that failed as an empty list. Where no database holds kea-dhcp6's leases, Jen asks kea-dhcp6 itself, and the sentence says which of these it is: "Kea's lease commands are not loaded in kea-dhcp6" (add `libdhcp_lease_cmds.so` to `hooks-libraries` in kea-dhcp6's configuration and restart it; kea-dhcp4 having the hook is not enough, each daemon loads its own); "kea-dhcp6 did not answer" (the daemon is stopped, or the Kea6 address under Settings, Kea is wrong; from 7.4.0-beta.2 Health's **kea-dhcp6 reachable** row and the Kea down alert say so, see the section on that row); "refused the command" or "something Jen cannot read as leases" (the details are in Jen's log). **A kea-dhcp6 on a lease file beside a kea-dhcp4 on MySQL** shows an empty IPv6 list with no sentence, because Jen reads the empty `lease6` table of that database: write `leases = no` under `[kea6_db]` in `jen.config` and Jen asks kea-dhcp6. **What Jen asks.** One walk of every lease in pages of 1,000 (`lease6-get-page`), kept for ten seconds, so a list may be up to ten seconds old; a release asks Kea at that moment, deletes on every configured server and forgets the reading.

---

## "kea-dhcp6 on <server> is not answering" (7.4.0-beta.2)

**Symptom.** Health's **kea-dhcp6 reachable** row is red, the Dashboard's Needs attention lists "kea-dhcp6 on <server> is not answering.", or a Kea down alert arrives whose text begins "kea-dhcp6 on". **Cause.** With IPv6 switched on, Jen asks kea-dhcp6 on every Kea server that has a Kea6 address (`version-get`) as often as it asks kea-dhcp4, and it did not answer: the daemon is stopped, the Kea6 address under Settings, Kea is wrong, or (through a Control Agent) the agent could not forward the command. The row carries what was said (an administrator reads it); the alert says the server name and nothing after it, because Kea's words can carry the control socket's address, and Jen's log keeps them once for each outage. **What to do.** Start kea-dhcp6 on that host or correct the address. One alert is sent when it stops answering and one when it answers again, to the channels that receive the Kea down and Kea up alerts. **A server with no Kea6 address** is not asked and is never reported: the row says so when no server has one. **A Control Agent that forwards nothing to kea-dhcp6** (it answers that its forwarding socket is not configured for dhcp6) is the same case: the server runs no kea-dhcp6, so it is never reported and sends no alert. A Control Agent whose kea-dhcp6 stopped ("unable to forward command") is reported as not answering. **A customized Kea down template** that uses `{server_name}` receives "kea-dhcp6 on <server>" for this alert; one that leaves it out names neither the daemon nor the server. **A limit.** Kea's `version-get` does not say which daemon answered, so a Kea6 address that points at kea-dhcp4's own socket reads as answering; the IPv6 Leases list then says what kea-dhcp4 answered to an IPv6 command.

## An IPv6 subnet shows no use bar, or no pool alert arrives for it (7.4.0-beta.2)

**Cause.** A use bar, the pool lines of Reports, `jen_subnet6_pool_size` and the utilization and exhaustion alerts exist for a pool of a FINITE size: at most 1,048,576 addresses in the subnet's `pools`, or that many delegated prefixes in its `pd-pools`, counted separately. A /64 of addresses has no bar and no alert by design: no number of leases is a meaningful share of it. A pool Jen cannot read (a hand-edited range Kea itself would refuse) makes the subnet's size unknown and is treated the same way. Use counts the current leases that sit INSIDE the pools, so a reservation outside every pool does not count against the pool. **An alert about an IPv6 subnet reaches a channel limited to some subnets** only when the IPv6 subnet is paired with one of that channel's IPv4 subnets (`[subnets6]` in `jen.config`); an unpaired IPv6 subnet's alerts go to the channels that have no subnet limit.

## "Kea does not report the bytes of option ... over its API" (7.4.1, rewritten in 7.4.2)

**Symptom.** A change to a server in Live API, or its switch to Live API, is refused with that sentence or with "Kea reports option ... with
no value over its API", or the options table says "Kea shows no value for this option: it has none, or Kea does not report it."

**Cause.** The configuration holds an option with sub-options (43, 82, 122; for IPv6 45, 56, 66, 94, 95, 96; or one your own
`option-def` gives the type `empty` and an `encapsulate` space) that is written as raw bytes, or written with no value at all. Kea answers
an empty value for both over its API. Every change over the API sends the whole configuration back, so bytes Kea did not report would be
erased. Jen lets such an option through only where it knows that the running Kea holds no bytes there: the last configuration Kea took is one
Jen itself sent with no such bytes in it, or Kea started from its file, has taken no configuration since, and the file, which has not been
written since that start, has none there (this second way needs SSH and a helper on the host new enough to say when Kea started). Where Jen
has SSH it also refuses when the file has bytes that the write would replace. One marked `never-send` with no value is not refused. In every
remaining case Jen refuses, and the refusal says what it lacks and names the restart of Kea after which it can tell. What the file says by
itself is not proof: Kea's own `config-write` writes the empty value into it.

**Fix, by what your file holds.** Each of these was given to Kea 3.0.5, 3.2.1 and 3.3.4 (kea-dhcp6 for 56). Check the file with `kea-dhcp4 -t <file>` before
you restart Kea.

- **Option 43 with bytes, in one place.** Save it again on the Options page: Jen adds the definition that lets Kea report it. By hand: add
  `{"name": "vendor-encapsulated-options", "code": 43, "space": "dhcp4", "type": "binary"}` to `option-def` at the top level of the file and
  restart Kea.
- **Option 43 with no value.** If you do not need it, delete it, on the Options page or in the file. Kea sends an option 43 with no value
  to clients with length zero; a deleted one is not sent at all, unless the global level holds option 43 with sub-options (an entry for 43 with
  no value there, and entries of `vendor-encapsulated-options-space`): the client then gets those. If you need it, put `"csv-format": false`
  on that entry AND add the definition above, then restart Kea: clients get what they got before, and Kea reports it. **Never add the definition while an entry with no
  value lacks `"csv-format": false`:** Kea refuses the whole file ("no option value specified") and does not start.
- **Option 43 in several places, some with bytes and some with no value.** The same two steps: `"csv-format": false` on every entry with no
  value, then the definition.
- **Option 43 used for sub-options in one place and written as bytes in another.** Do not add the definition: with it Kea takes option 43 as
  plain bytes everywhere and no longer appends the sub-options. Keep that server on File over SSH.
- **Option 43 that your file defines with the type `empty`.** If nothing uses its sub-options: first look for an option 43 with no value
  anywhere in the file, because Kea does not start with a `binary` definition while there is one ("no option value specified"). Give it a
  value (clients then get that value there), delete it, or put `"csv-format": false` on it. Then change the type in the definition to
  `binary`, and restart Kea.
- **A number Kea defines itself** (82 and 122; for IPv6 45, 56, 66, 94, 95 and 96). Kea refuses a definition of it. Keep that server on File
  over SSH, or write the option as sub-options at the same level: the option itself with no value, and one entry for each sub-option in its
  own space (`dhcp-agent-options-space` for 82, `cablelabs-client-conf` for 122, `v6-ntp-server-suboptions` for 56).
- **A number of your own** (224, for example) that your file defines with the type `empty` and an `encapsulate` space. If nothing uses its
  sub-options, do as for 43 above: first give a value to every entry of that number that has none, delete it, or put `"csv-format": false`
  on it, then change the type in the definition to `binary`, and restart Kea. Kea then sends the bytes and reports them.
- **A reservation holds it.** Editing the reservation in Jen keeps the option. Delete the reservation and add it again, or change the file.

**A server with SSH** has one more way: switch it to File over SSH on its Write mode card. The file is not written when it holds a value Kea does not
report, so nothing is lost. If the file also holds an edit Kea has not loaded, tick the discard box: Jen then takes the file as it is, edit
included, and says so. Kea runs what the file says from its next restart.

**A server in Read-only mode (7.4.3)** takes no change on any page, so switch it to File over SSH first. If the switch ends by saying that Kea shows an option with no value and its file has none there, a value the running Kea serves there is in no file and ends at the next restart, which the next save makes. Where the line says to save the option again, do that on the Options page first (on File over SSH the page writes Kea's file, so it can save an option Kea does not report over its API); where it says the Options page does not save a value there, write it down and put it in Kea's file. With more than one such place, write every value down first: saving the first one restarts Kea.

**An unfinished change that cannot be settled for this reason.** The Write mode card shows a second box above *Settle it now*, and its label says what is given up: either the bytes go out of the running Kea and stay in its file, or they are replaced in the file while Kea usually serves without them already (where it does not, they go out of it too). Where the file on the host was edited by hand and Kea restarted while the change waited, the box alone sends nothing: tick the discard box beside *Settle it now* as well. Every place is named (more than three are also listed). The box is a yes to exactly that: if the waiting change, the running configuration or the places differ when you press the button, nothing is sent and you are asked to open the card again (7.4.3). The same box is in the File over SSH panel. Switching to File over SSH with only the discard box ticked ends the unfinished change with nothing sent, and keeps the file.

**Restoring a revision on File over SSH.** A revision that Jen took from Kea's API has no value where Kea did not report bytes. Where the file
on the host has bytes at such a place, the restore keeps them and says so. When the file cannot be read, nothing is written.

**"put back without the bytes of option ..."** A change to several servers failed on one, and Jen put the others back over the API. The configuration it put
back held an option Kea had not reported, so that option is there with no value. Set it again if it had one.

If Kea's configuration was already written over the API by an earlier release, the bytes are no longer in the file: enter them again, or
restore an earlier copy of the file from the host.

## A text option reaches clients cut at its first comma (7.4.0-beta.3)

**Symptom.** A time zone (IPv6 option 41, `EST5EDT4,M3.2.0/02:00,M11.1.0/02:00`), a bootfile URL with a comma in it, or any other single piece of text set on the DHCP Options page arrives at clients as only the text up to its first comma. **Cause.** Kea reads the value of such an option as a comma separated list and a single-value option takes the first field. Releases before 7.4.0-beta.3 wrote the text as typed; Kea accepted the file and loaded it, so nothing complained. **Fix.** The Options page now escapes a comma and a backslash in these options as Kea reads them, on IPv4 and IPv6, and shows the text as you typed it. A value the file already holds with a bare comma is shown as written, with the note "Kea sends this value only up to its first comma. Save it here to send all of it." Set the option again on the page. An option written by hand into `kea-dhcp4.conf` or `kea-dhcp6.conf` needs the same escape (`\\,` inside the JSON string).

---

## A class cannot be deleted: "is still referenced by" an option or a template test (7.4.0-beta.3)

**Symptom.** Delete on the Client Classes page flashes `"<class>" is still referenced by: an option of subnet 5 (code 23)`, or names a reservation, an address pool, the global level, or "the template test of class <name>". **Cause.** Kea accepts the deletion of a class that something still names and then sends what is left: an option tagged with a class that no longer exists is sent to nobody. Jen refuses it and names every place that holds the name: a guard or additional list of a subnet, pool, prefix-delegation pool or shared network, a reservation, the `client-classes` list of an `option-data` entry at any level, and a `member('<class>')` in the `test` or `template-test` of another class. **Fix.** Detach the class, take the name out of the option's `client-classes` or out of the expression, then delete. The `client-classes` list of an option is edited in the configuration file (the Options page keeps it as it is); another class's test is edited on that class's own page.

---

## IPv6 pages show strange characters instead of addresses (fixed in 5.67.0-beta.16)

**Symptom.** With IPv6 management enabled on a Kea 3.x database, the IPv6 leases, reservations, devices and search results showed something like `�� � ...` or a long run of escape characters where an address belongs, and searching leases for an IPv6 address found nothing. **Cause (present in every release that has IPv6 management, stable 5.66.0 included).** Kea 3.x stores `lease6.address` and `ipv6_reservations.address` as sixteen raw bytes (`BINARY(16)`); Jen read them as text. IPv6 is off by default, so an install that only ever used IPv4 was never affected. **Fix.** Upgrade; Jen converts the bytes to the address text everywhere it reads them. Nothing in Kea's database was ever changed. **Searching leases:** type a whole address (`2001:db8::10`, in any spelling) for an exact match, or a fragment (`2001:db8`, `db8:1`) to find everything containing it; a whole address no longer also matches the longer addresses it is the start of (`::10` and `::100`).

---

## Reservations restored by an older Jen never match their client

**Symptom.** After restoring a Kea backup or import file through Jen, or migrating the Kea database from the Databases page, a reservation is listed with the right IP and name but the client keeps getting a dynamic address. **Cause (fixed in 5.67.0-beta.11, present in every release before it, stable included).** The export wrote a binary column — a reservation's identifier — as hex text, nothing decoded it, and the restore stored that text: the six-byte MAC `34:13:43:e6:0e:2a` came back as the twelve characters `341343e60e2a`. The row looks right in every listing; Kea simply never matches it.

**Find it.** Health Center → **Kea reservations have plausible identifiers**: `fail` names how many rows. It only recognizes what is recognizable: a hw-address that is 12, 16 or 40 hex-digit characters, or a DUID of hex-digit characters that decodes to a DUID type word (1 to 4). A client-id is different (v5.67.0-beta.15): it is opaque, and some embedded clients really do send their MAC as ASCII text, so a client-id counts as damaged — and fails the check — only when a lease shows the client using the decoded bytes. Without a lease to say, the check stays `ok` and mentions how many client-ids are hex text for you to review. Circuit-id and flex-id are never flagged — ASCII hex is legitimate text there.

**Repair it.** Settings → Databases → **Import** → **Check reservation identifiers** (superadmin). The page is a dry run: it lists each damaged row with the text stored now and the bytes it will become. Tick the rows and press **Repair selected**; each row is changed only if it still holds exactly what the preview showed, and only `hosts.dhcp_identifier` is written. If the correct identifier already exists on another reservation (you re-created it by hand) that row is skipped and left as it is — delete the damaged one from Reservations. Jen never changes Kea's schema; this is data, in the table Kea's own tooling would write.

**Ambiguous client-ids (v5.67.0-beta.15).** A client-id made only of hex digits with no matching lease is listed under *ambiguous, review by hand*, **unticked**, with the lease evidence (or the note that no lease matches). Tick one only if you know the client sends the binary form. When a lease shows the client sending exactly the stored text, the row is listed under *left alone* with no checkbox and is never repaired, even if its id is posted.

**Option values (v5.67.0-beta.15).** Per-host values of a few fixed-width DHCPv4 codes (subnet mask, routers, DNS and similar server lists, time offset, interface MTU, broadcast address, lease/renew/rebind times, server identifier) are checked too: a value whose length is exactly twice the code's width, all hex digits, that decodes to a plausible value (a real address, a contiguous mask, a lease time up to ten years) is listed in a second table, **unticked**, for you to review and repair. Text-typed DHCPv4 options (domain name, boot file, vendor data, …) are never listed — their text may legitimately be anything — so check THOSE by hand after a restore made before 5.67.0-beta.11. The DHCPv6 option table and `ipv6_reservations` cannot carry this damage and need no check: no Jen before 5.67.0-beta.11 wrote them at all (they joined the Kea backup in that release, with tagged bytes). Leases come back on their own — they expire and renew.

---

## A reservation's note is missing after an upgrade or a restore (7.3.0-beta.3)

Since 7.3.0-beta.3 a note is held by its reservation's key (the subnet, the identifier's type and the identifier), not by the row id of Kea's database. A note written before that, or restored from a backup made before it, has a row id only; Jen matches it to its reservation from Kea's database the next time the Reservations list, an edit, an export or Health is opened. Nothing needs to be run.

Health Center → **Reservation notes** says where things stand:

- **A warning, "N notes could not be matched ... yet"**: Kea's database did not answer, or this install does not read reservations from a database. The notes are kept and wait. Fix the Kea database connection and open Health again.
- **Green, "N notes belong to reservations that are no longer in Kea's database"**: the reservations were deleted outside Jen. The notes are kept and shown on no page, as before this release. If `[kea_db]` pointed at the wrong database when the match ran, correct it and open Health: the match is tried again for these notes each time Health runs.

A bookmark or a script that uses `/reservations/edit/<number>` still works: it is redirected to the reservation's key.

---

## "N leases in Kea's database have no hardware address ... Jen did not ask Kea" (7.3.0-beta.3)

Shown where Jen reads Kea's leases from Kea itself (or when you ask it to, under Settings → Kea → Where Kea keeps its data) while `[kea_db]` names Kea's MySQL database. kea-dhcp4 3.0 and 3.2 stop (an assertion, then `status=6/ABRT` in the journal) when they are asked over the API for a lease whose `hwaddr` is NULL in the table `lease4`, so Jen looks first and does not ask. Kea itself does not write such a row; a hand edit, another tool or a restored table can.

Find the rows on the Kea database:
```sql
SELECT INET_NTOA(address) FROM lease4 WHERE hwaddr IS NULL;
```
Then delete them, or give each the hardware address of its client. Jen reads leases again on the next page load. An install that reads leases from Kea's database (the default on MySQL) is not affected: its pages show such a row and never ask Kea for it.

---

## "Kea's lease commands are not loaded on ..." (7.3.0-beta.2)

This install reads Kea's leases from Kea itself, and Kea's configuration does not load `libdhcp_lease_cmds.so`. Settings → Kea → **Where Kea keeps its data** shows which hook libraries the install needs and whether Kea loads each, and its **Add the lease commands hook** button adds it and restarts Kea. By hand: add `{"library": "libdhcp_lease_cmds.so"}` to `hooks-libraries` in `kea-dhcp4.conf` and restart Kea. Until then no page can show a lease, and the alert loop logs one error a cycle.

On an install with no Kea database the Reservations pages read and write reservations through Kea itself (7.3.0-beta.4 and later; 7.3.0-beta.2 and beta.3 said they were not read). `docs/admin-guide.md`, "Where Kea keeps its data", has the whole of it.

---

## "Kea did not answer, so reservations in its configuration file are not shown", or "could not be read" (7.3.0-beta.5)

Reservations live in two places Jen reads: Kea's configuration file (asked of Kea with `config-get`, kept ten seconds) and its database. When Kea does not answer for the file, Jen no longer acts as if the file held none. Lists show what they have and say the file's reservations are missing. A delete, an Add, an import, a subnet delete, a lease release and the alerts' stale-reservation pass refuse or skip with the same sentence. The CSV exports, DDNS Reconcile and the plugins' read of reservations refuse as well (from 7.3.1 whatever the last read of the file showed). Investigation says "Reservations could not be read" and the Configuration Doctor skips its four reservation checks. Nothing needs fixing in Jen: make Kea answer (Health, "Kea servers reachable"), and the next read, at most ten seconds later, clears it.

On the usual install, reservations in Kea's MySQL table, with Kea stopped, a release of a lease, one or in bulk, is refused with "Jen could not tell whether this client has a reservation: ..." where 7.3.0-beta.4 deleted the lease in SQL. The refusal is the rule above applied to the release: Jen cannot tell a file-reserved client from another while Kea is silent. Start Kea (or wait for it to answer) and release again; a lease Kea no longer serves expires on its own.

An Add that says "already reserved in subnet" means the address or the client has a reservation in the same subnet in the table, the configuration file or a hosts database. Kea refuses two clients at one address unless its configuration says `ip-reservations-unique: false`; with that set, Jen accepts the second client too. Open the Reservations list: a reservation Kea does not use (the same client in both places) is marked "not used by Kea".

## "Kea holds two reservations for <address> in this subnet" on an Edit (7.3.0-beta.6)

Kea's hosts table has no unique index on the address, so two reservations of different clients at one address can be in it (an SQL insert leaves such a pair, and Kea accepts one where `ip-reservations-unique` is `false`). With the switch `true` or absent, Kea's `reservation-update` of one of them answers "Database duplicate entry error" and, measured on kea-dhcp4 3.0.5, 3.2.1 and 3.3.4 with MySQL and PostgreSQL, deletes the row it was asked to change. Jen cannot make Kea refuse first, so it refuses first itself and sends nothing. Open the Reservations list for that subnet, delete the one of the two that should not be there, and then edit the other. If both should stay, set `ip-reservations-unique` to `false` in Kea's `Dhcp4` (Jen then edits either row).

## A restore of a `kea-api` file says "not known" (7.3.0-beta.6)

The line "Kea did not answer, so Jen cannot tell whether this reservation was written" means Kea stopped answering during that reservation's delete, add or put-back. Nothing more was sent for it, the restore went on with the next one, and the summary counts it as "not known". Make Kea answer and restore the same file again: a reservation that is already there is skipped. The restore acts only on Kea's hosts database; a client that is also reserved in Kea's configuration file keeps that file entry, and the database row is restored beside it.

## The Reservations list is slow when reservations are in both places (7.3.0-beta.6)

With Kea's reservations in its MySQL table and at least one in its configuration file, every list statement reads the whole table: about 125 ms for a page at 10,000 reservations, 1.7 s at 100,000 and 18 s at 1,000,000, and four people at once at 100,000 each wait about 7 seconds. Nothing is wrong and nothing is lost. Keep the reservations in one place above about 10,000: move the file's reservations into the table (or the table's into the file). With none in the file the list is the table's own SQL, 15 ms at 100,000.

## "This file holds Kea's MySQL tables" and other export refusals (7.3.0-beta.5)

A table export of Kea (from an install that reads Kea's MySQL database) cannot be restored on an install that has no account on that database; the page says so and nothing is changed. Restore it with Kea's own tools, or give Jen the database under Settings, Databases, Connections. A `kea-api` export (an install that asks Kea) cannot be restored on an install that reads Kea's tables, nor on a Kea with no hosts database. Migrating Kea's database, the identifier repair and the lease-table export each say "needs Kea's MySQL database" on an install that reads Kea itself; that is not a fault.

## Reservations Page 500 Error

Usually a database schema mismatch. Check:
```bash
mysql -u kea -p -h YOUR-KEA-SERVER kea -e "DESCRIBE dhcp4_options;"
```

The column should be named `formatted_value` (not `dhcp4_value`). If your Kea version uses a different schema, check the Kea release notes for schema changes.

---

## DHCP Not Working After Subnet Edit

If Jen's subnet edit caused Kea to fail, a backup was automatically created. Restore it manually on your Kea server:

```bash
sudo cp /etc/kea/kea-dhcp4.conf.bak /etc/kea/kea-dhcp4.conf
sudo systemctl restart isc-kea-dhcp4-server
sudo systemctl status isc-kea-dhcp4-server
```

Or, from Jen (v5.16.0+): **Servers → Config history → <a good revision> →
Restore this revision** (superadmin) — it re-validates with
`kea-dhcpX -t` and restarts Kea for you.

### "The Kea config on <host> changed since you opened this form" (v5.16.0+)

The edit was **not** applied — this is the optimistic-concurrency guard,
not a bug. The config file on the host is different from what it was
when you opened the form: another admin saved a change, or someone
edited `kea-dhcp4.conf` directly. Reload the page (Jen re-reads the
current config) and redo your edit. **Servers → Config history** shows
what changed and who did it; an entry marked **external** is a hand edit
Jen noticed rather than made.

If instead you see *"No atomic guard on <host>: helper v1 / legacy"*,
the write went through on a best-effort check because that host is still
on helper v1 or the legacy `python3` path — upgrade it (**Settings →
Kea → SSH** — the button reads *Update helper* once a version is
already recorded, *Install helper* otherwise) to get the atomic guard
and out-of-band change tracking.

### An IPv6 subnet, shared network or prefix delegation change is refused (7.4.0-beta.3)

Every sentence below comes before anything is written, except the last two, which come from the change set.

- **"Cannot delete ... it still has N active leases and M reservations."** The subnet is in use. Release the leases (Leases page) and remove the reservations, then delete it. **"Could not verify subnet is safe to delete"**, or a sentence about IPv6 leases or reservations that could not be read, means a count could not be made (kea-dhcp6 or its database did not answer): the subnet is never deleted on a count that was not read. Fix the read, then try again.
- **"Subnet ID N is already in use"** is a subnet Jen records or kea-dhcp6 already has. **"Prefix ... overlaps ..."** names the subnet it overlaps, or says it overlaps one you may not see.
- **"Prefix delegation pool N: ..."** names the row. The prefix must be a network address of its length (no bits set past it), the delegated length not shorter than the prefix length, an excluded prefix inside the first delegated prefix of the pool (the prefix with the delegated length) and longer than the delegated length, and no two pools may overlap.
- **"Adding an IPv6 subnet needs access to all subnets"** and the same for shared networks: those are for an administrator with every subnet. A restricted administrator can move and delete a subnet they may see.
- **"No Kea server takes a change to kea-dhcp6"**: no server has an SSH host and a write mode that is not Read-only, and none has kea-dhcp6 on Live API. Give a server an SSH host (Settings → Kea → SSH), or switch its kea-dhcp6 to Live API on its Write mode card (the second block under the server's card, shown while IPv6 is on). A server set to Read-only is Read-only for both daemons.
- **"kea-dhcp6.conf not found on this server"** stops the whole change: every target must have the file.
- **"Jen could not record this change on its own side ... every server is being put back"** after Add or Delete: Jen's `[subnets6]` could not be written (a full disk, a name the writer refuses). Nothing changed on any server; fix the cause and try again.

### "🛑 ROLLBACK FAILED" after a multi-server change (v5.28.0, wording fixed v5.28.1)

A change to more than one Kea server (a subnet, shared network, DHCP
option, client class, or DDNS/D2 edit) committed successfully to at
least one server, then a later server refused it — and the attempt to
put the earlier server(s) back the way they were **also** failed (the
host went unreachable mid-operation, most commonly). The flash names
three groups explicitly: which server(s) **still have the NEW
config** (their own revert call is the one that failed — despite the
word "failed" here, this is the server with the config you did NOT
want), which were **successfully rolled back** (unaffected, already
back on the old config), and which server was **never changed at all**
(the one whose original commit failed first, triggering the whole
revert). **v5.28.0 shipped this message backwards** — it labeled the
still-new-config group as simply "failed" with no indication which
config they were actually left on; if you're troubleshooting a v5.28.0
box, treat "revert failed" as "this server still has the NEW config,"
not the old one. Either way this needs hand intervention: open
**Servers → Config history** for each named server and use **Restore**
to bring it to whichever version you want every server to agree on,
then confirm with a normal edit that they match. This is different
from the ordinary "changed since you opened this form" conflict below
— that one is refused before anything is written anywhere; this one
means a write already happened and its own undo didn't complete.

### "❌ … did NOT restart on the new config" and "↩️ rolled back" (v5.65.1)

A change was written and validated, but a server's Kea would not restart
on it. Jen now puts every server back on the config it had and restarts
it again ("↩️ rolled back … the change was NOT applied"), so nothing is
left on a new config with a stopped daemon; Jen's own bookkeeping (subnet
list, audit log) is not written, because the change did not happen. The
lines above show the failing restart's own error: fix that (a config
Kea's validator accepts but cannot start from, a broken unit, a missing
file) and repeat the change. If the rollback itself could not finish you get
"🛑 ROLLBACK FAILED" naming the servers, and a red banner on the Servers
page until you dismiss it: check the config on those hosts, restore the last
good one from Config history, and restart Kea there by hand. The banner lists
every unresolved incident (since 5.65.10 a later, clean rollback on another
server no longer replaces it): a clean change that restarts the server it names
clears its incident, and an administrator can dismiss them all. (Before
v5.65.1 this was a warning, `restart_failed`, that left the new config on
disk and the daemon stopped.)

### Kea is `failed` with `start-limit-hit` after saving reservations in File mode (fixed in 7.3.0-beta.5)

On a server in File mode, a save of a reservation kept in Kea's configuration file restarts Kea. systemd refuses to start a unit more than five times in ten seconds (`StartLimitBurst=5`, its default, which ISC's unit uses) and leaves it `failed`: `systemctl status isc-kea-dhcp4-server` says `start-limit-hit` and the journal says "Start request repeated too quickly". 7.3.0-beta.4 could do this to a server with six quick saves, and its rollback restart was refused the same way. Since 7.3.0-beta.5 Jen sends at most four restarts to one daemon of one server in eleven seconds, and a fifth waits; the change says "waited N s before restarting Kea". Jen cannot see a start it did not send (yours, or a second Jen's).

To bring Kea back, on the Kea host:

```bash
sudo systemctl reset-failed isc-kea-dhcp4-server
sudo systemctl start isc-kea-dhcp4-server
```

(`isc-kea-dhcp4-server` is the unit of ISC's packages, which is what Kea 3 comes from; `kea-dhcp4-server` is the unit of the distribution's own, older Kea package.) Then check Servers, Config history, for the last revision.

### "Kea did not stay running after the restart" (7.3.0-beta.6)

The change was written and validated, and Kea started, and then it was no longer running when Jen asked again at 1, 2 and 3 seconds. A start that works for a moment is something `kea-dhcp4 -t` cannot see: a control socket on an address the host does not have, a MySQL database with no `libdhcp_mysql.so` in `hooks-libraries`, a hook that refuses to load. Jen treated it as a failed restart: every server is back on the configuration it had and was restarted on it, and the lines say so ("rolled back ... the change was NOT applied"). Nothing needs undoing. To see why Kea stopped, on the Kea host:

```bash
sudo journalctl -u isc-kea-dhcp4-server --since "10 minutes ago"
```

(`kea-dhcp4-server` on the distribution's own Kea package.) Fix what the journal names and repeat the change. The rollback's restart waits about eleven seconds first, and says "waited N s before restarting Kea", because a unit that fell over has used up systemd's start limit by itself. If Kea is `failed` with `start-limit-hit` after that, bring it back as in the entry above. Every restart in File mode takes about three seconds longer since this check was added. If instead you see "Jen could not ask whether Kea stayed running after the restart", the check could not be made (SSH or the helper did not answer) and the restart was counted as done: run `systemctl is-active` for the unit on the Kea host.

A Jen that has just started waits too: it keeps no count across its own restarts, so a restart within the first eleven seconds of the process waits for that window to pass, and says so.

### Kea answers no DHCP after "unable to load leases from files while the lease file cleanup is in progress" (Kea 3.0)

A refused change over the API is followed by the previous configuration sent again (7.4.0-beta.3), because a refusal at the lease database or the commit can leave Kea holding its old configuration with no lease manager, and a refusal at the D2 client's start can leave the new one: the line says "Kea refused the change; Jen applied the previous configuration again" when that worked, and "the previous configuration could not be applied again; the daemon may have stopped serving - restart Kea on that host" when it did not (the file was never touched, so the restart brings it back). A `config-set` that reached Kea while its lease file cleanup (`kea-lfc`) was running was refused with that text. On kea-dhcp4 3.0.x the refusal can leave Kea with no lease manager, so it answers no DHCP until its configuration is next applied or it is restarted (`stat-lease4-get` says "no current lease manager is available"). Kea 3.3 refuses cleanly and keeps serving. This is Kea's defect and Jen cannot fix it; since 7.3.0-beta.5 the line Jen shows adds "Kea 3.0 can stop answering DHCP after this error until its configuration is applied again. Save the change again in a minute, or restart Kea on that host." Do one of the two. A longer `lfc-interval` makes the cleanup, and so the window, rarer.

### "Could not verify the current configuration on \<host\> — no changes were written" (v5.28.1)

A write to a v1-helper or legacy-engine host was refused because Jen
couldn't re-read that host's current config to check for a conflict
first (the host was unreachable, or the read itself errored) — a
different failure than an actual detected conflict. Through v5.28.0
this situation let the write proceed anyway, on the reasoning that a
transport failure isn't evidence of a real conflict; in practice that
meant the one host Jen couldn't verify was exactly the one it wrote to
regardless. Fix whatever is stopping Jen from reaching the host over
SSH (see "SSH connection failures" above) and try the edit again — it
was never applied.

### "The Kea config on the primary server changed since you previewed this import" (v5.28.0)

An import wizard's **Apply** step refuses to push a
config it never actually tested: it reuses exactly what **Preview**
tested, and refuses if either that test failed or the live config on
any of the servers it goes to has moved since (another admin's edit, a
hand change). The sentence names the server. Go back to **Review** and
preview again; Apply will push the freshly-previewed config once you
confirm it looks right. From 7.4.0 Apply also refuses, and writes
nothing, when the servers it would write are no longer the ones the
preview showed ("You confirmed ..., and Jen would now write ..."),
when a server's write mode changed, or when its address or
configuration file changed. "These servers would not take the same
import" means the servers would end differently. Jen compares, on every
server against every other, what the file brings: client classes (and the
order Kea tries them in), global options, shared networks, subnets and
reservations, with what an imported subnet takes from its shared network
and the global level (lifetimes, timers, DDNS and host name settings and
the like, in the value in force), the options its clients are given, the
definitions of those options, and what stands under `user-context`. The
sentence names each, with each server's value and the level it comes from.
A server set to Read-only is not written and not compared. Make the servers
agree, or set all but one to Read-only, and preview again.

- Two orders of client classes: put the classes in one order in the
  `client-classes` list of each server's Kea configuration file and restart
  Kea there. The arrows on the Client Classes page move a class on every
  server at once, so they may not bring two orders together.
- "Jen got no Kea version from ...": Jen needs the version to know what Kea
  does with a setting the configuration does not state. Check that Kea
  answers Jen on that server (Settings, Kea, Probe) and preview again.

### "… answered config-get as the Control Agent, not kea-dhcp4" (v5.28.1)

`connection_mode = direct` is set, but the URL Jen is talking to is
still the Control Agent (`kea-ctrl-agent`), not a real per-daemon
control socket — most often because only the daemon's `unix`
control-socket entry was ever configured, never an `http`/`https` one.
In direct mode Jen sends no `service` field, so the Control Agent
happily answers `version-get` for itself (looking identical to a real
daemon socket — same version string), but `config-get` comes back as
*its own* config with no `Dhcp4`/`Dhcp6`/`DhcpDdns` key, which used to
render every page reading live Kea data as quietly empty. Add a real
`http`/`https` `control-sockets` entry to the daemon (see "Direct
control sockets" in the admin guide) and point `api_url` at that port
instead — Settings → Kea → Probe now identifies this exact mismatch
before you switch modes, so use it to confirm the fix.

### "Set up direct socket": "… restarted with the new socket, but http://… didn't answer" / "answered as the Control Agent, not kea-dhcp4" (v5.29.0)

The Kea side worked — the entry is in the daemon's config, `-t` passed,
the daemon restarted — but the probe from the Jen host didn't get the
daemon on the new socket, so Jen deliberately changed **none** of its
own settings. "Didn't answer" almost always means the port isn't
reachable *from the Jen host*: a firewall on the Kea host, or a bind
address on a network the Jen host isn't on (the form's default is the
SSH host, which is usually right). Check `ss -ltnp | grep 8004` on the
Kea host and the daemon's log for `HTTP server … listening`, then run
the form again — the socket is already there, so it only re-probes.
"Answered as the Control Agent" means the address:port you chose is
the agent's own listener (`:8000`), not a daemon socket; pick the
daemon's port (8004 / 8006 / 53001).

### "tlsmissing" / "config validation failed … /etc/kea/tls/…" during an https setup (v5.29.0)

The apply carries the three TLS paths the socket references, and the
helper refuses to even test a config whose files aren't on the host —
so this means the `install-tls` push didn't land where the config
points. Jen runs the push first and stops if it fails, so seeing this
means something removed or moved `/etc/kea/tls/<service>/` between the
two steps (or a hand-made socket points somewhere else). Re-run the
form; the push is repeated every time.

### "https setup needs jen-kea-helper v4+" (v5.29.0)

The https option pushes certificate material through the helper's
`install-tls` op, which arrived in v4 — a v3 host can still do
everything else, including the http option. **Settings → Kea → SSH →
Update helper** (the legacy `python3` grant must be present for that
one run, as for every helper install), then the option enables itself.

### "Rotate stopped at …" / "ROLLBACK FAILED on …" after Rotate Kea CA (v5.29.0)

Rotate is all-or-nothing: the new CA is staged beside the live one,
every server is pushed, restarted and probed with the new material,
and only then does Jen switch to it. "Rotate stopped at *server*" means
that server's push, restart or probe failed and the servers done
before it were re-issued from the **current** CA and restarted — Jen
still trusts the CA it did before, nothing else changed; fix the named
server (usually the same reachability checks as above) and rotate
again. "ROLLBACK FAILED on *server*" is the one mixed state: that
server's re-issue itself failed, so it now holds a certificate from a
CA Jen never adopted and won't answer Jen. Run **Set up direct socket**
(https) for that daemon again — it re-issues from the current CA and
re-pushes — and the server is back.

### Health says the Kea CA is damaged, or the https setup says Jen's CA "is healthy, but it cannot issue a certificate ..." (v5.69.0)

Two different sentences, two different problems.

**"Jen's CA is damaged (...)"** means the CA at `/etc/jen/ssl/kea-ca.crt` / `kea-ca.key` fails a check, and the
sentence says which: it is expired, is not marked as a CA, cannot sign, or a verifier rejects what Jen would issue
from it. Where the `openssl` command is installed on the Jen host it judges the CA too (`openssl verify -purpose
sslserver` and `sslclient`), and a rejection reads "the daemon's own library rejects certificates issued from it for
sslserver: ..." with `openssl`'s own line. Two shapes both Jen's verifier and `openssl` reject are an Extended Key
Usage that is `anyExtendedKeyUsage` alone, and a self-issued CA whose Authority Key Identifier names a key other
than its own. Restore the CA files from a backup, or replace the CA with **Rotate Kea CA** and tick the
acknowledgment (a server that fails part-way cannot be put back on a damaged CA).

**Where Jen looks for `openssl`.** Jen runs the `openssl` command only from the fixed list `/usr/bin:/bin`, not from the PATH the service happens to run with. On a host where it is installed
somewhere else (for example `/usr/local/bin/openssl` only), Jen finds none and judges the CA by its own verifier alone: there is no second opinion. Health does not print a line for the missing
command - it prints the second opinion only when there is one, so the absence of the line is how you tell. Install the distribution's `openssl` package, or link it into `/usr/bin`, to get it.

**"Jen's CA is healthy, but it cannot issue a certificate the verifier accepts for *name*"** means the CA is fine: its
name constraints do not permit that address or host name (or the host name is one a certificate cannot carry, such
as one with an underscore or a trailing dot). Nothing was changed on the host and no acknowledgment is needed:
change the address, or replace the CA with **Rotate Kea CA**.

**"parked record for *server* kea-*service*"** in the Kea mTLS Health row is a certificate Jen kept for a server
that is configured but is not on an https endpoint now (switched to the Control Agent or http). Its daemon may still
present the certificate, so Jen keeps the record and keeps watching its expiry; Rotate leaves it alone, and it is the
daemon's again when the server is switched back. **Forget stale records** keeps it ("Kept 1 parked record(s)"); remove
the socket under Settings → Kea to drop it.

**"*server* kea-*service* is parked and its daemon still runs a certificate from the CA Jen replaced"** (Health; "tls-superseded" on Servers) is what a Rotate leaves behind for a server that was not
an https endpoint when it ran: the daemon keeps the certificate it had, from the CA Jen no longer trusts. Nothing is wrong until it is dialed over https again; then the setup says "the socket is there
but its certificate is from a CA Jen no longer trusts" - remove the direct socket and set it up again. Removing the socket ends the note.

**"a rotation's bookkeeping for *server* kea-*service* is unfinished"** (Health; "rotation-pending" on Servers) means a CA rotation changed what that server's daemon depends on and Jen could not yet write the final note (the database refused it). The rotation itself finished. Health names it; the next Rotate, or Forget stale records, finishes the note from Jen's files once the database answers. Nothing is for you to do except fix the database if it stays down.

**"Jen holds *files* for *server* kea-*service* but no certificate that says which machine they belong to"** (the refusal of a recovery) means files remain for a record whose certificate is gone, so Jen cannot tell which machine they belong to and will not make the server a rotation target on a guess. Remove the direct socket and set it up again, or restore the previous host.

**"Jen's record for *server* kea-*service* was forgotten on the operator's word"** (Health; "record-forgotten" on Servers) means someone ticked the box on Forget stale records for a parked record. Jen no longer
watches that certificate's expiry while the daemon may still present it. A later setup of the socket, or its removal, ends the note.

**"Jen holds files but no certificate record for *server* kea-*service*"** is a group of Jen's own record files with no live certificate and key pair (an interrupted cleanup, a partial restore). Forget stale
records removes it; or set the socket up again. A file in the folder whose name Jen does not write is named and never touched.

**"its certificate names *name* as the machine it was installed on; this record's SSH host is now *host*, a different machine"** or **"... this record's address is now *host*, a different daemon"** (in the refusal of a Rotate, and Health)
means the certificate Jen kept does not name the SSH host Jen logs into (it must be the certificate's last name), or the address it dials (any name the certificate carries), as the server record has them now. Jen keeps the record.
Remove the direct socket and set it up again on the new machine, or restore the previous SSH host or address.

**"its saved certificate names no address and no machine"** means the certificate Jen signed for this server has no DNS or IP name Jen can read (no subject alternative name, an e-mail or URI one only, or one that does not parse), so it proves nothing about which daemon it was installed on. Remove the direct socket and set it up again, or restore the certificate Jen issued. Nothing is changed on any host. A certificate's DNS names are the ones a TLS verifier's own parser accepts (an underscore, a trailing dot, a tab, a wildcard, a label over 63 characters is none), so a certificate whose only DNS name is one of those reads the same way.

**"an IPv4-mapped IPv6 address is a different name from the IPv4 address it wraps"** (v5.69.4) means a server's SSH host, Kea API address or https bind address is spelled `::ffff:10.0.0.9`. A TLS client that dials `10.0.0.9` does not accept a certificate for the mapped spelling, and the reverse, so Jen refuses the spelling where it would issue a certificate for it, and refuses a record saved earlier with one at the https setup and at Rotate Kea CA (nothing is changed on any host). Use the IPv4 address spelled as itself under Settings -> Kea. Passwords are not affected: for a password the two spellings are still one place.

**"Config drift needs access to all subnets"** and **"Metrics settings need access to all subnets"** (v5.69.4) mean the account is limited to some subnets. The drift check names subnets by id, name and CIDR across the whole Kea config, and the Prometheus scrape lists every subnet, so both need an account that may see every subnet; the three Health rows that name subnets read "fleet-wide summary is for unrestricted accounts" for such an account.

**"*other* already manages kea-*service* on *host*: one daemon, two records"** in a Rotate refusal means a second server record - one that is not dialed over https now included - shares this record's SSH host and service: the certificate a rotation installs would replace the one that record holds. Remove one of the two records, or re-point it at its own host (the setup refuses to run while two records share a daemon, so "set it up again" is not the remedy here).

**"A direct-socket recovery on *server* is not proved" with "A config Jen wrote to the Kea host (a restored revision, or an import) is on disk, but the daemon did not restart on it"** (v5.69.3) means a **Restore** from Config history, or an import applied from Subnets, wrote the config to the host and the restart that follows it failed - the daemon may be stopped, or still running the config it had before. Jen keeps the note on Servers and in Health (as a stopped daemon) until a restart of that daemon works: restore again, or - for kea-dhcp4 - use **Restart Kea** on Servers once the config is right (that button restarts kea-dhcp4 only; a note for kea-dhcp6 or D2 ends by restoring again or by a superadmin's acknowledgment); a superadmin can also acknowledge it after checking the daemon on the host. Restoring a revision needs a superadmin whose password was confirmed in the last ten minutes, like downloading it unmasked.

**"the bookkeeping of an earlier rotation for *server* kea-*service* is not finished"** (a Rotate refusal) means a note an earlier rotation left on Servers could not be finished because the incident store refused the write. Nothing was changed. Try again when the database answers, or press **Forget stale records**, which finishes it from Jen's files. A rotation note is Jen's own bookkeeping: it has no Acknowledge button.

**"stale record for *server* kea-*service* (its server is no longer configured)"** is a certificate Jen kept for a
server that has since been removed. Rotate ignores it. Press **Forget stale records** on the Kea CA card (a
superadmin; it changes nothing on any host). If the certificate folder cannot be read it says so and forgets nothing.

**"Jen holds no record of the certificate this socket should present"** after a setup re-run means the socket is in the
daemon's config but Jen has no copy of the certificate for it (it was forgotten, or never kept). Jen records
"remote-unknown" - it cannot say which certificate the host holds - and the fix is to remove the direct socket and set it up
again, so Jen issues and keeps one.

**"the prepared CA's name constraints do not permit *name*: discard the prepared CA ..."** means a CA you prepared (or
placed) refuses a host and every rotation reuses it. Discard it under Settings → Kea and rotate again (Jen stages its own CA),
or change the address.

**"*kea-b* already manages kea-dhcp4 on *host*: one daemon, two records"** means two server records name the same
SSH host and already hold a certificate for the same service; the second https setup would replace the first's
certificate. Remove or re-point one of the records.

### A red "migration failed — not enabled" / "not loaded" chip on the Plugins page (v5.28.1)

One of a plugin's own `db_migrations` failed to apply — a schema
conflict from a manual database change, or a genuinely broken
migration in a plugin release. The plugin is deliberately **not**
enabled (a fresh install) or **not loaded** (an existing one, on the
next Jen restart) with a bad schema underneath it; the chip shows the
underlying SQL error. Fix whatever it names directly against the
database, then reinstall the plugin (fresh install) or restart Jen
(existing install) to retry — the migration tracking table only
prevents re-running an already-applied migration, so a fix followed by
a retry is always safe. If the chip is showing for a plugin that was
working fine before a Jen upgrade and you're confident the schema
itself is fine, this is NOT the v4.4.19 "load anyway" carve-out — that
only ever applies automatically to a version that has already migrated
cleanly once before; it can't be forced from the UI, by design.

### A plugin shows "reads Kea's MySQL tables", or Health warns "Plugins read Kea's data through Jen" (7.3.0-beta.7)

The plugin reads Kea's leases or reservations with its own SQL, and this install reads at least one of them from Kea itself
(a lease file, a database only Kea reaches, reservations in Kea's configuration file). The plugin's tables of leases and
reservations can be empty or out of date. Update the plugin under Settings → Plugins. All seven bundled plugins read
through Jen from their 7.3.0-beta.7 releases on. For a plugin from elsewhere, its author adds `"kea_stores": ["sql", "api"]`
to the manifest once it uses Jen's reads (`plugins/README.md`), or `"kea_stores": []` if it reads nothing of Kea's (7.3.0-beta.8). Disabling the plugin clears the Health row.

### DNS sync or Presence says "answered with a redirect ... Jen does not follow a redirect" (7.3.0-beta.8)

The address saved for the DNS server (or for a Presence HTTP sink) answers by sending the request somewhere else, most often
`http://` to `https://`, or a name to a different name. Jen sends a sign-in with these requests and sends it only to the address
you entered. Open the plugin's settings and save the address the server really answers on.

### A page says "Kea's address answered with a redirect ... Jen does not follow one" (7.3.1)

The address saved for the Kea server answers a command by sending it somewhere else. Kea never does that with its own API,
so there is a reverse proxy in front of it, most often one that sends `http://` on to `https://`. A command to Kea can carry
Kea's database password, and Jen presents its client certificate with it, so Jen sends it only to the address you entered.
Open Settings → Kea and save the address that answers the command itself. The form asks for the API password again (a saved
password is never sent to an address it was not typed for), the save needs a superadmin who signed in recently, and Jen is
restarted afterward. The DDNS page's lookup says "Lookup failed: the
DNS server answered with a redirect" for the same reason about the provider's address (Settings → Kea → DDNS).

### With two Kea servers, a stopped first server is "did not answer" and the second is not read (7.3.2)

Jen reads another server in place of the first only when that server answers `ha-heartbeat`, which is Kea's own word that it
runs HA, unless the first server itself last answered that it runs no HA (7.4.0). While the first server runs no HA, no server stands in for it, so a second server in HA with a third is not read in the first one's place, and a first server that is slow to answer does not change that: only its own next answer replaces what it said. When the first server runs HA, or has not said, a server that answers `ha-heartbeat` may stand in, and Jen does not ask whose partner it is. A Jen that was started
while the first server was already stopped has not heard that answer and behaves as before. Two servers with no HA between them have their own leases and their own
configuration, so the second one's answer is never shown as the first one's. Until 7.3.2 it was: the Leases page of an
install that reads leases from Kea itself said "0 active leases" while the first server was down. Start the first server,
or configure HA in Kea if the two are meant to be a pair.

### DNS sync says "This server's saved subnet selection could not be read" (7.3.0-beta.8)

The stored list of subnets for that DNS server is not a list (a row changed by hand, or a restore of a damaged one). Jen changes
nothing on the DNS server while it is so. Open the server under DNS sync, choose its subnets again and save.

### DNS sync says "Jen could not read Kea's leases or reservations or IPAM's entries, so nothing was changed", or a plugin's picker is empty (7.3.0-beta.7; "or IPAM's entries" from 7.3.0-beta.8)

From 7.4.0-beta.2 (Local DNS Sync 1.3.0, Host Watchdog 1.3.0, Wake & Actions 1.3.1) the sentence names what could not be read: DNS sync
says "Jen could not read Kea's leases, so nothing was changed; the details are in Jen's log." (or Kea's reservations, IPAM's
entries, Kea's IPv6 leases, Kea's IPv6 reservations), and the pickers of Watchdog and Wake-on-LAN say on the page why they are
empty, with the sentence Jen's own pages show for that read. The cause and the fix are the same as below.

From 7.3.0-beta.8 this also appears, for reservations, on an install that keeps reservations in Kea's MySQL database AND in
Kea's configuration file while Kea does not answer (or has not answered since Jen started): Jen cannot read the file's
reservations then, and does not hand a plugin the database's alone. It clears when Kea answers.

A bundled plugin asks Jen for Kea's leases and reservations, and Jen could not read them: Kea is stopped, its API is not
reachable, or its database is away. The plugin does not act on an empty answer: DNS sync stops that sync, and the pickers
of Watchdog and Wake-on-LAN show no reservations with a warning in Jen's log. Fix what Network → Health shows for Kea;
the plugin's next cycle reads again. An `ImportError` naming `leases4` or `reservations4` in the log means the plugin's
release is newer than Jen: update Jen to 7.3.0-beta.7 or later. An `ImportError` naming `leases6`, `leases6_of_subnet`, `leases6_of_duid`,
`reservations6`, `ipv6_enabled`, `subnet6_map` or `subnet6_for_ip` means the same for the IPv6 reads: update Jen to 7.4.0-beta.2 or later.

The IPv6 reads also say "IPv6 is off in Jen." while the IPv6 switch (Settings, Kea) is off. That is not a failure of Kea: a plugin that
reads IPv6 leases or reservations has nothing to read until IPv6 is turned on, and Jen refuses the read instead of answering "none".

### "Could not start the plugin install service" / a plugin install/remove flashes an error after being queued (v5.28.0/v5.27.0)

Installing or removing a plugin on a systemd host is a two-step
hand-off: the page queues a request and a root-privileged service
carries it out, and the page only shows success once that service's
own result confirms it. If the flash names a reason (a `requires_jen`
version mismatch, a checksum failure, a missing tag) act on that
directly. "Could not start the plugin install service" means the
trigger itself didn't fire — run `sudo ./install.sh` to repair
`jen-plugin-install.path` and the `jen-plugin-install.service` unit, then try
again. Health → "Update and plugin triggers" says whether the path unit is watching. If a request seems to hang with no result at all, check
`sudo systemctl status jen-plugin-install.service` and
`sudo journalctl -u jen-plugin-install.service` on the Jen host.

### A "baseline" revision appears after upgrading a host's helper (v5.20.0)

This is expected, not a hand edit Jen noticed. The very first config Jen
records for a server/service is always a **baseline**, and a host
crossing from helper v1 to v2 gets a second one — the raw-bytes hash the
v2 helper reports isn't comparable to the hash Jen computed itself under
v1, so Jen records a fresh baseline to compare future reads against
rather than flagging the difference as an **external** change. No action
needed; it happens once per server/service, right after the upgrade.

---

## Upgrades and the versioned layout (v5.14.0+)

Jen installs each release into `/opt/jen/releases/<X.Y.Z>/` and points
`/opt/jen/current` at the live one. `sudo journalctl -u jen-update.service`
has the in-app updater's output.

**"ERROR: no release signature published for vX.Y.Z" or "release
signature verification failed" (v5.26.0+).** Every release from
v5.26.0 on is signed, and the updater refuses to install anything it
can't verify — this is the intended fail-closed behavior working
correctly, not a bug to work around. It means either the release you're
pointed at genuinely has no `SHA256SUMS.sig` asset (check the release
page on GitHub) or the asset is present but doesn't verify against the
key `jen-update-root.py` has embedded — which would mean the release
was tampered with, or you're looking at a fork that signs with a
different key. Don't disable the check; find out which of those it
actually is first.

**An in-app update to 5.14.0 rolled back.** Expected — the updater on a
5.13.x box is the flat one and can't create the versioned layout. Take
5.14.0 with `sudo ./install.sh` once; every in-app update after that
works.

**Roll back to the previous release:**
```bash
ls /opt/jen/releases
sudo ln -sfn releases/<X.Y.Z> /opt/jen/current
sudo systemctl restart jen
```

**`jen.service` fails with "No such file or directory" on the
interpreter.** `/opt/jen/current` is missing or dangling. Point it at a
real release (command above), or `sudo ./install.sh --repair` from the
tarball.

**Disk filling with old releases.** The updater keeps `current` + the
newest other + anything marked `.keep`; it prunes the rest on its next
run. Delete extras by hand with `sudo rm -rf /opt/jen/releases/<X.Y.Z>`
(never the one `current` points at).

**Layout refusals (v5.67.0-beta.5+).** `install.sh`, `uninstall.sh`, and
the root self-updater all validate `app_dir`/`config_dir`/`data_dir`
through one shared check (`docs/ARCHITECTURE.md` §3.1/§6.1) on every
privileged run, not just at fresh-install time. Each refusal names the
exact fix:

- **"... must be a dedicated directory, not a shared system path" /
  "... must not live under /tmp" (etc.)** — the path you gave is (or is
  under) a shared FHS location Jen refuses to live in or under. Choose
  a dedicated subdirectory instead — `docs/installation.md` Method 1c
  lists every refused root.
- **"... may only contain letters, digits, '.', '_', '-' per path
  segment" / "... must be at most 200 characters"** — the path's
  grammar, not its location, is the problem. Rename the directory.
- **"... existing parent <dir> is not root-owned" / "... is writable by
  group or other"** — an *existing ancestor* of the path, not the path
  itself, fails this check. The writable-by-group-or-other case names
  its own one-line fix: `sudo chmod go-w <dir>`. The not-root-owned case
  means something other than root administers that ancestor at all —
  there's no safe workaround short of choosing a path whose ancestors
  really are root's own.
- **"... already exists and is a symlink"** — refusing to install
  through a symlink at the target path itself (not an ancestor):
  something pre-planted it there. Investigate before removing it; this
  is exactly the attack the ancestor check above also exists to close.
- **"... already exists, is not empty, and does not carry Jen's own
  marker"** — a *fresh install* target must be absent, empty, or
  already marked as Jen's own (`.jen-directory` inside it). The checker
  decides install versus upgrade itself: a recorded layout file, a
  marker, or Jen's own content in the app directory (`releases/`,
  `run.py` or `jen.py`) means an upgrade; an empty directory you
  pre-created is a fresh install, and a directory holding somebody
  else's files is refused — and left exactly as it was (5.67.0-beta.8
  and earlier treated it as an upgrade, then changed its ownership and
  stamped it). A *config* or *data* directory with Jen's content
  (`jen.config`; `icons`, `branding`, `backups` or `keys`) is accepted as
  a reinstall target without a marker. If this is genuinely your Jen
  directory and was refused, check it really contains that content.
- **"... must not live under /root"** (5.67.0-beta.9) — the service runs
  with `ProtectHome=yes`, which hides `/root` (and `/home`) from it, so
  nothing under either can work. Choose a path under `/srv`, `/opt` or
  a dedicated volume.
- **`uninstall.sh`: "The installed /usr/local/sbin/jen-update-root.py
  predates --check-layout and there is no jen-update-root.py beside
  this script"** (5.67.0-beta.9) — the installed updater is from a release
  that does not know the layout check (a 5.66.0 box, or one rolled back to
  it). Run `uninstall.sh` from the extracted release tarball, which carries
  its own copy and is preferred over the installed one.
- **"This install's <role> is already <path> — relocating an existing
  install is a runbook (docs/runbooks.md), not a flag"** — see
  `docs/runbooks.md` §5.
- **"<role> (<path>) does not carry Jen's own marker and isn't
  recognizable as one — refusing"** (uninstall only) — `uninstall.sh`
  refuses to `rm -rf` a directory it can't confirm is genuinely Jen's.
  If it really is, create the marker by hand as root (`role = app_dir`
  — or `config_dir`/`data_dir` — and `version = <installed version>`,
  two lines, in `<dir>/.jen-directory`, mode `0644`) and retry; if it
  isn't, you likely have `/etc/jen-layout.conf` pointing somewhere it
  shouldn't — check it before doing anything destructive by hand.

**A native install shows Docker wording — no Update button, no Restart
button (v5.67.0-beta.2 through beta.5 only).** Settings → System says
"Updates are the container image's job" and the Restart card talks
about `docker compose restart jen`, even though this box was installed
with `install.sh`, not Docker. The bug: `jen/services/plugins.py`'s
`is_systemd_host()` used to answer "is this systemd" by checking
whether `JEN_ROOT` was set in the environment — and the relocatable
install added in v5.67.0-beta.2 made the rendered systemd unit set
`JEN_ROOT` too, so every native install from that release through
v5.67.0-beta.5 answered "not systemd," exactly like a container or a
dev checkout. Fixed in v5.67.0-beta.6
(`jen/services/runtime.py::deployment()` is the one place that question
is answered now, and it never reads `JEN_ROOT`). The button this bug
hides is the only way to reach the fix, so updating a box stuck on one
of the affected betas needs the one line the button itself would have
run — **and the box must be on the beta channel**, because the updater
offers a pre-release only to one (a stable-channel box finds nothing newer
than the beta it is on, and the command does nothing). Put `channel = beta`
under `[updates]` in `jen.config`, then:
```bash
sudo systemctl start jen-update.service
journalctl -u jen-update -f
```
Or skip the updater: extract the newer release tarball and run
`sudo ./install.sh --upgrade`.
Nothing else about the box is wrong — Jen itself, the plugin manager's
root-managed install path, and the data-directory check all silently
fell back to their Docker/dev behavior on the same bug, and all three
are fixed by the same update.

---

## "No DEBUG logging left on" (v5.68.0-beta.3)

Investigation logging (Trace or Servers) puts a Kea server's logger at DEBUG for 5, 15 or 60 minutes and the Kea host puts it back by itself at the deadline (since 5.68.0-beta.29: helper build 15 arms a timer on that host; Jen's sweep also checks every minute and shows what the host reports). The Health Center row **No DEBUG logging left on** fails when a server's time is up and the restore has not happened — Kea is then writing a packet dump for every client.

1. **Press *Turn it off now*** on Trace or Servers. It is the same restore with no waiting; the flash line says whether the daemon took it by `config-reload` or a restart, and what failed if it did not.
2. **If the button fails too**, the cause is the same one the sweep keeps hitting — usually SSH to the host or the Kea host helper (Settings → Kea → SSH), or a config that changed under it. The banner and the Health row quote the error.
2a. **"Kea's running log level is unconfirmed" (v5.68.0-beta.23).** Jen reads the running Kea (`config-get`) after every reload and restart and only lets go of the entry when it has SEEN Kea back at its original level. The row says *unconfirmed since &lt;time&gt;* when Kea's API did not answer that read, and names what it saw when the logger is at something else (neither investigation DEBUG nor what it was before - a hand edit, or a second tool). Jen looks again every minute and does not reload or restart a Kea it cannot see. Check Settings → Kea → Probe; once the API answers the next sweep reads the logger and finishes or drops the entry. A reload that Kea applied while its reply was lost is found the same way.
2b. **"Kea on &lt;name&gt; is not back at its original log level" on the Servers page (v5.68.0-beta.23).** Jen restored the config file and then LOOKED at the running Kea, and did not like what it saw. Three cases, each with its own sentence: *Jen reloaded 3 times and restarted once; Kea is still at DEBUG 55* - Jen has stopped; run `config-reload` (or restart kea-dhcp4) on the Kea host yourself, then press **Forget** (it looks first and will not forget a Kea still at DEBUG). *Kea's running logger is &lt;level&gt;, neither investigation DEBUG nor what it was before* - a hand edit or another tool changed it; Jen has left it alone; set what you want, then press Forget. *The Kea that Jen's API settings answer for is not running the file Jen wrote* - `[kea] api_url` and the server's SSH host name different Kea servers; fix whichever is wrong (Settings → Kea warns when they resolve to different addresses), and check the Kea on the SSH host - it was restarted on the DEBUG file and may still be running it.
2c. **"Jen's record of investigation logging is unreadable" (v5.68.0-beta.24).** The `investigation_logging` setting (Jen's index of what is on) holds something that is not a record - a partial write, a hand edit, a restore from a damaged backup. Jen no longer reads that as "nothing is on": turning logging on is refused, and the Health row **No DEBUG logging left on** fails until Jen has examined EVERY Kea server - its config file and its running Kea - and rebuilt the record (anything it finds at DEBUG is adopted and shown, and put back when its time is up). The scan retries every minute while the record is unreadable, and the row says when it last tried and what it could not examine (*kea-b: config unreadable*, *kea-c: running daemon not observed*). Nothing is rebuilt from a partial look, because the server it could not read may be the one at DEBUG: fix the connection to the server named (SSH, or the Kea Control Agent) and the next minute's scan finishes it. The old value is kept in the settings table as `investigation_logging.damaged`; turning logging on or off is refused until the record is rebuilt (a stored entry that is itself malformed counts as unreadable too, and the row names its server id).
   **The Servers page banner and the button (v5.68.0-beta.26).** While the record is unreadable the Servers page says so, and removing a Kea server in Settings (or blanking its SSH host) is refused with the same reason: Jen cannot tell whether that server is at investigation DEBUG, and removing it would lose the only way to put it back. If the rebuild keeps listing a server it cannot examine (*no Kea server with SSH is configured*, *kea-b: no SSH*) because there is nothing Jen can reach, an admin with access to every subnet can press **I checked every Kea by hand**: it asserts that you have looked at each Kea's `kea-dhcp4` logger yourself and none is at investigation DEBUG. Jen then replaces the record with an empty one, keeps the old value in `investigation_logging.damaged`, and writes an audit row naming you and what could not be examined. The button appears only while there is something recorded that the rebuild could not examine.
2d. **A logger left at DEBUG under Jen's marker is not "on" (v5.68.0-beta.24).** Investigation logging is DEBUG at debuglevel 55. A running `kea-dhcp4` logger that still carries the `jen-investigation` marker but is at another level (DEBUG 0, DEBUG 30) is reported as *DEBUG at debuglevel N, not 55* and left alone, like any other level Jen did not set; set it in the config file, reload Kea and press **Forget**.
2e. **"Changing its ssh_host now would point Jen at a different Kea" when saving Settings (v5.68.0-beta.27).** A server that has investigation logging on, or a restore not finished, keeps the settings that say which Kea Jen reaches: the API URL, the SSH host, the SSH user and the Kea config path. Jen refuses the save (and writes an audit row) because the Kea that is at DEBUG would be left there with nothing that could put it back. Press **Turn it off now** on Servers, wait for it to finish, then save. Credentials and the display name are not identity and can be edited meanwhile. The same refusal appears while Jen's record of investigation logging is unreadable (2c above). "Refused: duplicate or unknown server id" means the Additional Servers form repeated a server id or named one that is not configured - reload the page and try again.
2f. **The same refusal from the setup wizard, or from a direct-socket page, or about the connection mode (v5.68.0-beta.28).** The rule of 2e is enforced by the one place every change to `jen.config` passes, so it applies to every page that saves it: *Investigation logging is on for X ... turn it off from Servers first* appears wherever you were (the wizard's Connect or SSH step, Settings -> Kea, Set up / Remove direct socket) and nothing was saved - and for the two direct-socket pages nothing was sent to the Kea host either. *The connection mode is how Jen reaches EVERY Kea* means the Control Agent / direct switch is global, so ANY server's investigation logging blocks it. *Jen's settings could not be read (its database is unavailable)* means Jen's own database is down: Jen cannot tell whether a Kea is at DEBUG, so it refuses to turn logging on and to change where it reaches a Kea until the database is back (Health -> Jen database). *Jen could not check whether a Kea server has investigation logging outstanding* means the check itself failed: try again, and read the server log if it persists. Do not run `sudo ./install.sh --configure` while logging is on - the installer cannot see Jen's record.
2g. **"this write would remove the marker that tells Jen what to put back" when restoring from Config history, applying an import or authoring a config (v5.68.0-beta.28).** A server with investigation logging on keeps a marker in `kea-dhcp4.conf`; a write that carries a config without it is refused, before anything is sent, because it would leave Kea at DEBUG with nothing to say how to put it back. Press **Turn it off now** on Servers, then repeat the action. The same sentence naming *the settings could not be read* or *the record cannot be read* means Jen cannot tell whether the server has an entry: fix 2c / the database first. Ordinary subnet and option edits are never refused for this reason.
2h. **"Jen restarted Kea once (it had no config-reload to try) and will not again" (v5.68.0-beta.28).** The Kea on that host cannot be asked to re-read its config (no `config-reload`, or its API does not answer), so putting its log level back needs a restart - and the restart failed. Jen tried once and stopped, rather than restart a production daemon every minute. Make the unit start (`systemctl status kea-dhcp4-server`, or `isc-kea-dhcp4-server`), restart it, check the level, then press **Forget** on Servers. **"server N now names <host>" on a removed entry:** the number now belongs to a different Kea than the one logging was turned on for; restore the original by hand (the row says how) and press Forget.
3. **If the banner still shows after the config was fixed**, the file is clean but Kea has not taken it (v5.68.0-beta.9): a reload was refused and the restart failed. Jen keeps trying every minute; fix whatever stops Kea restarting (`systemctl status kea-dhcp4-server`, or `isc-kea-dhcp4-server` on older packages) and the next try finishes it.
4. **A server that was removed from Jen** while its logging was on cannot be reached any more: the Health row says *investigation logging may still be on on &lt;name&gt; (removed from Jen)* and gives the host and the config path. Do the by-hand edit below on that host, then press **I restored it by hand** on the Servers page.
5. **By hand**, on the Kea host: in `kea-dhcp4.conf`, find the `kea-dhcp4` entry in `loggers`, set `severity`/`debuglevel` back to what its `user-context.jen-investigation.restore` says (`"absent"` means delete the key; `{"created": true}` means delete the whole entry), delete the `jen-investigation` key, and `config-reload` (or restart) Kea. A hand edit that removed the marker is fine: the next restore finds nothing to change in the file and still reloads the daemon.
   **The restore marker is unreadable (v5.68.0-beta.13).** If the Health row says *the restore marker on &lt;name&gt; is unreadable — restore by hand*, the `jen-investigation` marker lost its `restore` object (a hand edit or a partial write). Jen changed nothing and will not guess what the logger was before. In `kea-dhcp4.conf` set the `kea-dhcp4` logger's `severity`/`debuglevel` to what you want (usually your old level; remove `debuglevel` if it had none), delete the `jen-investigation` key, and `config-reload` (or restart) Kea; or repair the marker's `restore` object and Jen restores it itself within a minute.
6. A log that still has no packet dump after turning it on usually has a more specific logger entry of its own (`kea-dhcp4.packets`) with its own severity; that one wins for its component.

## "The configuration is locked" when saving a setting (v5.68.0-beta.18)

Jen takes an advisory lock on `jen.config.lock` (in `/etc/jen`) for every save, and `sudo ./install.sh --configure` holds the same lock while its wizard is open
so a save cannot be overwritten by the installer's older copy. A save made during the wizard waits up to 30 seconds and then fails with *`…jen.config.lock is held
by another process (the installer's --configure?)`*. Finish or cancel the wizard (the lock is released when the installer exits) and save again. If nothing is
running, check `fuser /etc/jen/jen.config.lock` for a stuck process. The lock file must be owned by the service user (the installer creates it that way). **If
Jen cannot open it, the save is refused (v5.68.0-beta.19)** - it used to carry on without the lock - and is never "repaired" by swapping in a new file
(v5.68.0-beta.20: a lock belongs to a file, so a second file is a second lock); the message names the file and the fix, on the same file: `sudo chown <the Jen service user> /etc/jen/jen.config.lock; sudo chmod 600 /etc/jen/jen.config.lock`.
A symlink at that path is refused outright; remove it. `sudo ./install.sh --configure` needs `flock` (`util-linux`) and says so if it is missing.

## "Problems inbox sweep" is red (v5.68.0-beta.17)

The Problems inbox is filled by a sweep every five minutes that tails each SSH-configured server's Kea log. A quiet inbox could mean a quiet network or a sweep that cannot read the log; the Health Center row **Problems inbox sweep** tells them apart: it fails when a server's log has not been read for six sweeps in a row (thirty minutes) and names the server, its last successful read and its last error.

1. **`HelperUnreachable` or a timeout**: Jen cannot SSH to the host. Check Settings → Kea → SSH (key, user, host, trust) and the host's firewall; the sweep retries on its own every five minutes and the row turns green on the first successful read.
2. **`no-helper`**: the Kea host helper is missing, or too old to have `tail-log`; press **Update helper** on the Servers page. The sweep reads the log through the helper only.
3. **`missing`** ("log file not found"): the row names the file it looked for and says the host answered - this is not an SSH problem (v5.69.0-beta.6). Jen reads the file the `kea-dhcp4` logger's own `output-options` name, and `[kea] dhcp4_log_path` (Settings → Kea → SSH → **Kea log path**, a `*.log` under `/var/log`) only when the logger names none. The usual cause is a logger that writes to `stdout` - Kea's journal output, which no file reader can see. **Start at Settings → Kea → Kea logging**: the card shows where the running daemon writes its log, and choosing *Logging to file (Readable by Jen)* there makes Kea create and write the file, with Jen checking that it really does. If Kea already writes a file somewhere else, set **Kea log path** on the SSH card instead. For a server Jen cannot write to, **Tools → Doctor** shows "Kea's log is not written to a file" with the `output-options` block to paste into the logger's entry in `kea-dhcp4.conf` (a file under `/var/log/kea`, flushed, rotated at 10 MB with four old files kept), after which Kea needs a reload. A file output whose `pattern` has no `%D` is the second Doctor note: its lines carry no date and time, which Jen's parser needs.
4. **"the sweep itself last ran at …"** means the scheduler is not running the job: check the Background workers row and the service log.

**No DHCPv6 client ever appears on the Problems page (7.4.0-beta.4).** DHCPv6 rows need IPv6 switched on in Jen (Settings → Kea → Kea6 Control Plane) and, for the kinds read from the log, a kea-dhcp6 that writes a log FILE on a server Jen reaches over SSH. A packaged kea-dhcp6 logs to its standard output, which Jen cannot read: give its `kea-dhcp6` logger an `output-options` entry whose `output` is a file under `/var/log/kea`, or set `[kea6] dhcp6_log_path` (Settings → Kea → SSH to the Kea server, the field "kea-dhcp6 log path", which is there with IPv6 on while some server's kea-dhcp6 names no log file Jen may read, whatever kea-dhcp4's logger says) to the file it already writes. The Health Center row above does not cover the kea-dhcp6 log, and for this first cause the service log has no line either: a kea-dhcp6 log file that is not there, or a `kea-dhcp6` logger that names no file, is the packaged case and not an error of the sweep, so nothing is written for it. Check it by hand: read the `output-options` of the `kea-dhcp6` logger in that host's `kea-dhcp6.conf`, and whether the file it names exists. Every remaining cause is in the service log: the sweep's line names a kea-dhcp6 log it could not read as `<server> (kea-dhcp6): <code>`, with the codes of the list above except `missing`, and an IPv6 lease read that failed as `IPv6 leases: <error>`. At INFO kea-dhcp6 names a client only on a failed allocation and on a decline, so a client that is refused for a different reason shows up only while kea-dhcp6 logs at DEBUG (investigation logging for kea-dhcp6). A user restricted to some subnets sees a DHCPv6 row only for an IPv6 subnet they may see.

## "… so the previous logging was put back" (Settings → Kea → Kea logging)

Kea accepts a log file it may not write and then logs nothing anywhere, so the Kea logging card proves a change to a file before it lets it stand: it asks the running kea-dhcp4 to write one line that carries a one-time value (`jen-log-proof-…`) and looks for that line in the file over SSH. When it cannot prove the change it puts the previous logging back, and the message says what Jen did and read:

1. **"Kea accepted the change on … but Jen could not prove that it writes to …, so the previous logging was put back. Jen asked kea-dhcp4 on … to write a line to … and did not find that line in the last 1000 lines of the file, on any of 5 reads."** The usual cause is a file, or a `/var/log/kea`, that the account kea-dhcp4 runs as (`_kea` on ISC's packages) cannot write: `ls -l /var/log/kea` on the Kea host, and let Kea make the file itself (choose a name that does not exist). Less often something moved or replaced the file inside those seconds (a logrotate rule for a file Kea already rotates), the server Jen reads over SSH is not the one its API address reaches (the Doctor names that), or the server wrote more than 1000 lines between Jen's request and its read (a very busy server, above all at DEBUG): choose again at a quieter moment. A logger entry of its own that keeps one of the two lines out of the file does not cause this: Jen asks for both, and either one is the proof.
2. **"Its severity is FATAL (or NONE), so there is no line Jen can ask kea-dhcp4 to write, and … was already there …"** At those two severities nothing makes Kea write a line. Choose a file name that does not exist yet (Kea creates it, and that is the proof), or set the logger's severity to ERROR or lower first and choose the file again.
3. **"… and … was not created, so Jen could not tell whether kea-dhcp4 may write there."** Kea could not make the file: check who may write `/var/log/kea`.
4. **"… and kea-dhcp4 did not answer on any of 5 tries, so nothing could be proven."** The daemon accepted the change and then answered none of Jen's requests for a line: it may have stopped, or the API address stopped answering (in Control Agent mode the agent answers for a daemon it cannot reach, and Jen counts that as no answer). Jen then tries to put the previous logging back. With the daemon stopped that usually fails too, and the message then says so (item 8): the new output may be what the daemon starts with. See the Kea Servers page, start the daemon, and read on the card what it writes to.
5. **"Its configuration has logger entries besides kea-dhcp4, and no line Jen asked for was found in the last 1000 lines of the file, so Jen has no line to go by …"** The configuration has `loggers` entries besides `kea-dhcp4` and neither line Jen asked for reached the file. An entry may send or filter both lines, or Kea may not be able to write the file, and Jen cannot tell which. Choose a file name that does not exist yet (Kea creates it, and that is the proof), and check who may write `/var/log/kea`.
6. **"… and could not read that file over SSH on any of 5 tries (…), so nothing could be proven."** or **"… and the file was not there on any of 5 reads: kea-dhcp4 did not create it."** In the first, SSH or the Kea host helper stopped answering after the change (the words in parentheses are the read's own); in the second, Kea accepted a file it could not create: check who may write the directory.
7. **"The previous logging was already in place when Jen went to put it back."** Something restored the logger between the change and the put-back (a second tool, or a restore from Config history). Nothing more was written.
8. **"… and putting the previous logging back failed: …"** (or "… failed." with no lines) The lines after the colon are the change set's own. The message then says what the daemon writes to now, or "Jen could not ask … what it writes to now: kea-dhcp4 did not answer." when the daemon did not answer (it may be stopped: see the Kea Servers page). Fix what the lines name, then choose again.

An ERROR line `DHCP4_PARSER_FAIL … jen-log-proof-…` in Kea's log, or an INFO line `COMMAND_RECEIVED Received command 'jen-log-proof-…'`, is that check: Kea refused a configuration test (or a command) it was meant to refuse, and applied nothing. See "Kea logging" in the admin guide.

## Log Locations

| Log | Location | How to view |
|---|---|---|
| Jen application | systemd journal | `sudo journalctl -u jen -f` |
| The installer (apt, pip, venv, systemctl, mysql output) | File | `sudo less /var/log/jen-install.log` (v5.67.0-beta.18) |
| Kea DHCP | systemd journal | `sudo journalctl -u isc-kea-dhcp4-server -f` |
| Kea Control Agent | systemd journal | `sudo journalctl -u isc-kea-ctrl-agent -f` |
| DDNS updates (a `run_script` hook of your own, or D2) | File | the path in `[ddns] log_path` (Settings → Kea → DDNS) |

---

## High Availability

### Active node not being detected correctly

Jen uses `ha-heartbeat` to identify the active node. Check:

1. Both servers are reachable from Jen (test API URLs manually)
2. HA mode is set in **Settings → Infrastructure → High Availability** and matches `ha-mode` in `kea-dhcp4.conf`
3. The `role` field is set correctly for each server — the active node must have `role = primary`
4. Kea HA is actually running — check `systemctl status isc-kea-dhcp4-server` on both nodes

A server that does not answer `ha-heartbeat` is never read in place of the first one (7.3.2).

### HA failover alerts not firing

1. Confirm an alert channel is configured with the **HA failover / state change** alert type enabled
2. Check the Jen logs for `ha-heartbeat` errors: `sudo journalctl -u jen -n 50 --no-pager`
3. HA state monitoring only runs when multiple servers are configured — single server setups don't query `ha-heartbeat`
4. (7.4.0) The alert covers kea-dhcp6 too, while IPv6 is on: its message names the daemon (`kea-a (kea-dhcp6)`). It is asked only of a server whose kea-dhcp6 answered
   Jen's last probe, and a kea-dhcp6 that runs no HA hook is not an HA member and sends nothing. Check Health, "kea-dhcp6 reachable", first
5. (7.4.0) In a hot-standby pair a partner that was away for a few seconds sends nothing from the server that stayed up: the state `hot-standby (partner unavailable)` is told
   only once Jen has read it for fifteen seconds, counted in time from the first reading (so it is not later when the failed host is off and Jen's
   looks are slow). `partner-down` is told at once. A load-balancing pair with Kea's default `delayed-updates-limit` shows the same interim under
   Kea's own name, `communication-recovery`, and is treated the same way; there an 8 s restart can be told and told back, because the server leaves
   `communication-recovery` only at its own next heartbeat

### An alert or a page says "hot-standby (partner unavailable)" (7.4.0)

The server is still in `hot-standby` (or `load-balancing`) and its own `status-get` says its partner is not answering: Kea has not made it `partner-down`
yet. Read the sentence beside the state on the Servers page, or in Health's "HA state healthy" and "Kea pair" rows:

- **this server is NOT answering clients yet; Kea takes over by its own failure detection.** This is the standby, and its primary is gone. It
  answers NOBODY until Kea makes it `partner-down`, and Kea does that only after `max-unacked-clients` clients (10 by default) have each gone unanswered for
  `max-ack-delay`. With few clients asking, clients get no address for as long as this lasts. Bring the primary back; or set `max-unacked-clients: 0` in the HA hook of both servers, and a server
  then takes over as soon as its partner has been silent for `max-response-delay`, without waiting for clients.
- **this server answers its own share only.** A load-balancing server without its partner: the partner's clients get no answer until `partner-down`.
- **this server answers alone.** The primary of a hot-standby pair without its standby: every client is answered, and there is no backup.

Check first that the partner is really down and not only cut off from this server: if both servers run and cannot reach each other, the primary becomes
`partner-down` and keeps answering while the standby shows this state. `GET /api/v1/servers` says it as `ha_partner_unreachable: true` beside an unchanged
`ha_state`. If the state shows for a pair that is healthy, look at the HA hook's `url` of each peer and at a firewall between the two servers.

### Health says "Kea pair" is warning, or a released lease came back (7.3.0-beta.5)

This is for two Kea servers where Jen reads leases from Kea itself. The check names what it found: a server that does not answer, a state that is not steady (`waiting`, `syncing`, `ready`: a server is on its way somewhere, usually after a restart or a `config-set`, and the check clears in seconds), `partner-down`, or "both servers say the other is down and both answer DHCP": the link between the servers is cut, each serves from its own lease list, and the list Jen shows is one server's. Fix the link; the pair resynchronizes by itself, and leases both made meanwhile are the same addresses. "Subnet N holds different numbers of leases" means the servers' assigned counts differ by more than the larger of 10 addresses and one percent: Kea's HA copies leases clients make but not leases changed by hand, so a lease added or deleted on one server only stays there, and a resync can bring a deleted one back.

A release sends the delete to every server. If one did not answer, the page says "... did not answer, and still holds it ... Release it again when <server> answers." Do that; the lease is then gone on both. Until then a restart of the other server can copy it back.

### Servers page shows "HA mode not configured" warning

Go to **Settings → Infrastructure → High Availability** and set the HA mode to match your Kea configuration. If you're not running HA, remove the extra server from **Additional Servers** to clear the warning.

---

## DDNS / D2 (v5.23.0+)

### D2 status shows "D2 did not answer version-get"

1. `dhcp-ddns.enable-updates` must be `true` on the Naming tab first — D2 status is skipped entirely while it's off.
2. In `direct` connection mode, confirm **Settings → Kea → DDNS → D2 Control Socket** (`[d2] api_url`) is set and points at D2's real control socket (conventionally port 53001) — without it, D2 has no endpoint to answer on.
3. Confirm `kea-dhcp-ddns` is actually running: `sudo systemctl status isc-kea-dhcp-ddns-server` (or `kea-dhcp-ddns-server` on the distribution's own, older Kea package).

### The IPv6 Naming form is read-only, or says "Could not read kea-dhcp6.conf"

The IPv6 half of the Naming tab (`/ddns?tab=naming&family=v6`) is written like every IPv6 change, by each server's own kea-dhcp6 write mode (over SSH, or over the API for a kea-dhcp6 on Live API). A grayed form with the sentence "No Kea server takes a change to kea-dhcp6" means no server has an SSH host and none has kea-dhcp6 on Live API: set an SSH host under Settings → Kea → SSH, or switch its kea-dhcp6 to Live API on its Write mode card. "Could not read kea-dhcp6.conf from the active server" means the active server has no readable kea-dhcp6.conf (the SSH host is wrong, or the helper cannot reach the file). The page is not there at all (404) while IPv6 is off. D2's own errors on the Status tab are one set for both families: when they climb, the Health Center's D2 checks say whether kea-dhcp4, kea-dhcp6 or both send updates.

### The Naming save says "DDNS updates cannot be turned on: ... holds max-queue-size 0" (7.4.0)

The dhcp-ddns block of kea-dhcp4.conf or kea-dhcp6.conf on the server it names holds `"max-queue-size": 0`. Kea accepts that file while updates are off, and with updates on the daemon does not start ("queue size must be greater than zero"). Jen's page cannot write that line and keeps it as it finds it. Remove the line (or give it a number such as 1024) in the file on that server, then save again; nothing was written to any server by the refused save.

### The Naming save says "hostname-char-set is not a pattern Kea accepts" (7.4.0)

The sentence names the construct. Kea's regular expressions are POSIX extended ones: use a bracket expression such as `[^A-Za-z0-9.-]` (Kea's own example) rather than an inline flag, a `(?:...)` group or a lookahead. `\d`, `\w` and `\s` are saved but are the letters d, w and s there: the form warns, and `[0-9]` or `[A-Za-z0-9_]` is what they were meant to be.

### The Naming or D2 Configuration tab shows its values and no Save button (7.4.0)

The tab says "DDNS naming needs access to all subnets." or "D2 configuration needs access to all subnets.": the signed-in admin is limited to some subnets (Settings → Access & Security → Users → subnet access). Both tabs are settings of the whole daemon, for every subnet, so only an admin with every subnet changes them; give the account every subnet, or sign in as one that has them.

### D2 Configuration tab says "Could not read kea-dhcp-ddns.conf"

The active server needs SSH configured (Settings → Kea → SSH) and a Kea host helper at **v3 or newer** — v1/v2 helpers predate D2 support and refuse the read outright. Check the helper version in Settings → Kea → SSH and click **Update helper** if it's behind.

### D2 statistics — what each error counter means

The Status tab's D2 stats table mirrors `statistic-get-all`'s own names:

| Statistic | Meaning | Likely cause |
|---|---|---|
| `ncr-received` | Update requests dhcp4 handed to D2 | Informational — not an error count |
| `ncr-invalid` | A request D2 couldn't parse | Version mismatch between dhcp4 and D2, or a corrupted install |
| `ncr-error` | D2 accepted the request but failed to act on it | Usually a downstream DNS problem (see `update-error` below) |
| `update-sent` | DNS updates D2 actually transmitted | Informational |
| `update-signed` | Of those, how many were TSIG-signed | Should equal `update-sent` if every zone has a key configured |
| `update-unsigned` | Sent without a TSIG signature | Expected only for a zone with no `key-name` on the D2 Configuration tab — otherwise means the zone/key pairing didn't take |
| `update-timeout` | The DNS server never replied | Check `dns-servers` IP/port on the D2 Configuration tab, and that the target DNS server is reachable from the D2 host specifically (not just from Jen) |
| `update-error` | The DNS server replied with a rejection | Almost always a TSIG key mismatch (wrong secret, wrong algorithm, or the zone's `allow-update` doesn't reference the key by the same name) — re-generate and re-paste the key on both sides rather than guessing which half drifted |

### TSIG key won't delete — "still referenced by a domain"

Jen refuses to remove a TSIG key while any forward or reverse domain on the D2 Configuration tab still names it — remove or repoint those domains first. This mirrors client classes: an in-use key gone missing would leave D2 unable to sign updates for that zone at all.

### Verify tab shows a mismatch that Status doesn't

The Verify tab queries the Jen host's own system resolver (`socket.getaddrinfo`/`gethostbyaddr`) — the same path any ordinary client on that network would take. A mismatch here after D2 shows "ok" on Status usually means either the change hasn't propagated (DNS caching / zone transfer delay) or the Jen host's resolver is pointed at a different DNS server than clients actually use.

---

## Mobile

### Pages are slow to respond on iPhone

If tapping requires two taps or navigation is delayed, you are running a version before 2.5.7. Upgrade to v2.5.7 or later.

### The More sheet does not open

Ensure JavaScript is enabled in Safari. The bottom tab bar's More button, the Filters sheet and the More actions sheet all require JS; the tab bar's other four buttons are plain links and work without it.

### Table data is hard to read on iPhone

Tables reflow into per-row cards on iPhone as of v2.5.4. If you're seeing a wide horizontal table, you may be on an older version or have a browser zoom level set that exceeds the mobile breakpoint.

---

## Alert Channels

### A server with your own CA is refused after moving Jen to Ubuntu 26.04

Ubuntu 26.04 runs Python 3.14, and from Python 3.13 the default certificate check is stricter than it was on 22.04 and 24.04: a CA certificate must carry `keyUsage` (with `keyCertSign`) and a subject key identifier. A CA made with a plain `openssl req -x509` has no `keyUsage`, so an email server (STARTTLS) signed by it is refused with `SSLCertVerificationError`, and the same rule applies to the other servers of your own that Jen calls over HTTPS. The connection to Kea's API is not affected: Jen judges it as it did before. A Docker install runs Ubuntu 24.04's Python and is not affected either.

Make the CA certificate again from the same key and the same name, then replace it wherever it is trusted. Certificates it already issued stay valid if they carry an authority key identifier (`openssl x509 -in server.pem -noout -ext authorityKeyIdentifier` shows it); issue a new one if not.

```bash
openssl req -x509 -new -key ca.key -days 3650 -subj "/CN=your CA's name" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" -out ca.pem
```

### ntfy alerts not arriving

1. Confirm the ntfy server URL is correct (include `https://` or `http://`)
2. Test the channel using the **Test** button in Settings → Alerts — check the response message
3. For self-hosted ntfy, ensure the Jen server can reach your ntfy instance on the configured port
4. For protected topics, confirm the access token is correct

### Discord alerts not arriving

1. Confirm the webhook URL is valid — it should start with `https://discord.com/api/webhooks/`
2. Test the channel using the **Test** button
3. Check that the Discord channel the webhook points to still exists and hasn't been deleted

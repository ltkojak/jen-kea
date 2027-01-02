# Jen — Architecture & Threat Model

This document exists because a lot of Jen's security-relevant design
decisions only ever lived in CHANGELOG entries and one very long audit
conversation. Writing them down once means the next person touching this
code — future maintainer, contributor, or another audit session — starts
from the actual reasoning instead of rediscovering it from scratch.

## 1. System overview

Jen is a single Flask application, deployed as one process (`run.py`),
that manages Kea DHCP servers directly:

```
┌─────────────┐         MySQL (jen_db)        ┌──────────────┐
│   Browser    │◄──────────────────────────────│   MariaDB    │
│  (HTMX UI)   │         MySQL (kea_db)         │ (jen + kea)  │
└──────┬───────┘                                └──────────────┘
       │ HTTPS
       ▼
┌─────────────────┐   Kea command HTTP API    ┌───────────────┐
│   Jen (Flask)    │──────────────────────────►│  Kea DHCP4/6  │
│   run.py         │   SSH (config push,       │  Server(s)    │
│   www-data user   │   restarts, log reads)    │               │
└─────────────────┘◄──────────────────────────┘└───────────────┘
```

The command HTTP API is reached one of two ways, chosen by
`[kea] connection_mode` (`jen/services/kea.py`):

- **`ca`** (default) — one `kea-ctrl-agent` endpoint routes commands to
  each daemon by a `"service"` field. Every release before v5.10.0 did
  only this.
- **`direct`** — Jen talks to each daemon's own `http`/`https` control
  socket. ISC deprecated the Control Agent in Kea 3.0 and **removed it in
  3.2**, so `direct` is the only option on current Kea. `kea-dhcp4` and
  `kea-dhcp6` each get their own URL (`[kea] api_url` / `[kea6] api_url`,
  explicit port required), and the `"service"` field is omitted. For an
  `https://` socket Jen can present a client certificate (`[kea]
  api_client_cert` / `api_client_key`) — Kea's per-daemon TLS socket
  defaults `cert-required` to true, so mutual TLS is the norm. The client
  key sits under `/etc/jen/ssl` readable by `www-data`; a compromise of
  the Jen process exposes it exactly the way it already exposes the Kea
  SSH key — one more reason for the planned Kea-host helper (§3.3), not a
  new class of exposure. Each server's v6 endpoint and authored bind
  address are its own; `[kea6]` is the primary's override only.

Deliberately **not** an agent-based architecture. There's no separate
process running on each Kea server the way Stork's `stork-agent` works —
Jen connects out to each Kea server directly, either via the command HTTP
API (for reads/live status) or via SSH (for config file changes and
service restarts). This is a real, considered tradeoff:

- **Why:** a single-process, no-agent design is dramatically simpler to
  deploy and maintain for a solo admin managing a handful of servers. No
  agent to install/update/monitor on each Kea box, no separate
  agent-to-server protocol to secure.
- **The cost:** it doesn't scale to fleets the way an agent architecture
  does, and config changes go through SSH + generated scripts rather
  than Kea's native config-management hooks. See §3.3 below for how
  that's mitigated.

Jen's own data (users, sessions, audit log, alerts, devices, plugin
state) lives in `jen_db`. Kea's own data (leases, reservations, DHCP
options) lives in `kea_db` — a separate MySQL database that Kea itself
owns the schema for. In production these are typically two different
databases (possibly on different hosts); Jen never modifies Kea's schema,
only its data, and only through the same tables Kea's own tooling would.

## 2. Trust model summary

Jen has three tiers of user: `viewer` (read-only), `admin` (day-to-day
management, scoped to assigned subnets when subnet restrictions are
configured), and `superadmin` (full access, including database
export/import, plugin management, and system settings). The permission
matrix is enforced primarily through two decorators —
`@login_required` and `@_admin_required`/`@_superadmin_required` — plus,
for anything subnet-scoped, `current_user.can_access_subnet()` /
`add_subnet_restriction()` checked per-query.

**Where Jen reaches a Kea server is a superadmin's setting (v5.69.0-beta.10, Q179, RBAC-004).** Three tiers by what each owns: `admin` is the day-to-day DHCP estate
(subnets, shared networks, options, classes, reservations, leases, alert channels; DDNS naming and D2 configuration belong to an admin with EVERY subnet, since no single subnet owns them: RBAC-009); `superadmin` is where Jen connects, its secrets and its users. The Kea API
address, the connection mode, the SSH host, user and config path and the additional servers decide where Jen's stored credentials are sent, so a change to any of them is a superadmin's with a
recent password confirmation. The rule is not a list of routes: it is the second identity guard (`access.identity_change_needs_superadmin`), registered beside the investigation guard and asked
by `AppConfig._write_parser` for every write that changes a server's `api_url`, `ssh_host`, `ssh_user`, `kea_conf`, the connection mode or the set of servers - a route, a plugin
or a hand-made POST meets the same refusal (the Kea6 and D2 sockets, an additional server's IPv6 and D2 addresses and the database hosts are on `config.destination_view` too, since v5.69.0-beta.11; `jen/tools/restore.py` writes the file as root, outside the app). Outside a request (`install.sh --configure`, tools) and for an API-key request there is no signed-in session to judge, and the guard answers nothing;
the routes carry `@_superadmin_required` + `@_recent_auth_required(minutes=10)` so a person is sent to confirm rather than meeting the sentence, and the Settings → Kea page shows an admin the
same cards as facts. A password a form keeps, or a server inherits from another, is a separate rule (CRED-002, CRED-003): the credential follows its endpoint.

**The idle deadline is one function, and `POST /session/touch` moves `last_active` and nothing else (v5.70.0-beta.4, Q208).** `jen/services/session_timeout.py::deadline(session, user)` is `last_active` plus the user's own timeout or the global one (None when the timeout is off, or when `last_active` is missing, unreadable or naive - None is never 'expired'); `check_session_timeout`, the `X-Jen-Session-Expires` response header, the `<body data-session-expires>` attribute and the touch route all read it, so the number the page shows is the number the server enforces. The touch endpoint is `@login_required`, POST only and CSRF-checked like every POST (a GET is 405, an anonymous or cross-site caller never reaches it, and a session already past its deadline is signed out by the middleware before the view runs); it writes `session["last_active"]` and answers `expires_at` (null when the timeout is off) and `now`, and it grants nothing a page load does not: any ordinary request already extends the session. `last_active` moves on every request a signed-in person's browser makes except `/api/`, `/metrics`, `/static/`, `/session/touch` (its own writer) and a request marked `X-Jen-Poll: 1` or `?_poll=1` (v5.70.0-beta.5, Q210: the pages that refresh themselves - Health Center, HA maintenance, a Trace watch, and the Servers page, whose reload is a navigation and so carries the query form - send it, so an open tab does not hold a session open for ever); `session_timeout.extends()` is the one definition. The header is a request-side convention that can only STOP an extension, never cause one, so a forged one is the forger's own loss and it is not a capability. The browser is told the deadline as an epoch second or the word `off`, always beside the server's clock (`X-Jen-Session-Now`), and counts against that clock on a monotonic timer; a person held at the forced password change is signed in and may keep the session with the touch. An expired GET of an ordinary page is redirected to `/login?next=<that page>`; a POST, the sign-in and sign-out pages, `/api/`, `/metrics`, `/static/` and the session endpoints carry no `next`, and the sign-in page's `_safe_next` stays the only parser of it. A field error (`jen/services/forms.py::flash_field`) is a flash with a field name: the name reaches an `id` lookup in the browser, so it is validated against `[a-z0-9_\-\[\]]{1,64}` (`fullmatch`) and anything else is an ordinary flash; the message is always escaped.

**Which secret goes to which endpoint is one function (v5.69.0-beta.11, Q180, CRED-004).** `jen/services/credentials.py::resolve(parser)` is the definition, and `AppConfig.apply`, `derive_kea_servers`,
`kea._endpoint_for`, the Configuration Doctor and the Health row "Every endpoint has a credential" ask it: a secret is used at its own endpoint, or inherited by another daemon ON THE SAME HOST
(`auth.same_host`); an endpoint on a different host with no secret of its own has none, and `_endpoint_for` answers with a sentence and sends nothing. The writer asks one more question for every write
(`AppConfig._write_parser` -> `credentials.move_refusal`, never per form): a saved password does not follow an endpoint to a new host, and does not appear on a second host, unless it was typed in this
request (`mutate(fn, typed=...)`). Legacy extra servers that inherited the primary's password across hosts since 5.10 are converted once at start, audibly (`credentials.materialize`: a copy, the
`api_pass_shared` marker, an audit row each). The matrix of every shape the reviews named is `tests/test_credential_destinations.py`; a new shape is a row BEFORE its fix (RELEASE_AUDIT step (n)).

That subnet-restriction layer has been the single most common source of
real bugs found across this project's audit history — not because the
underlying mechanism is flawed, but because it has to be applied
*consistently* by every route and secondary endpoint that touches
subnet-scoped data, and new endpoints have repeatedly been added without
it. If you're adding a new route that touches leases, reservations,
devices, or anything else tied to a subnet: apply subnet restriction
there too, even if it feels obviously admin-only. It's the checklist
item that has actually mattered in practice.

**The subnets themselves are scoped (v5.69.4, Q204, RBAC-005).** A subnet's id, name, CIDR and counts are data too: a list of subnets, a Compare Leases row, a Health message that names one, a drift or Doctor finding, a
metrics scrape - each is shown only for the subnets the caller may see, through `current_user.filter_subnet_map` / `can_access_subnet`, or it is a WHOLE-CONFIG surface that needs `all_subnets` (the Doctor, config history, the drift
check, the metrics token and its save) or a superadmin's. A row for a subnet the caller may not see is dropped, never renamed, and never counted into a visible row. Sweep S16 reads every use of the subnet map in the tree.

**An IPv6 subnet is visible through its pair or by its own id (Q280, RBAC-007 and RBAC-008).** From 7.4.0-beta.3 an account (`users.subnet6_access`) and an API key (`api_keys.subnet6_access`) have a second list, of IPv6 subnet ids, beside
the IPv4 list. The rule is still stated once, in `access.subnet6_visible`: an IPv6 subnet is visible to a caller with every subnet, or whose IPv4 list holds the IPv4 subnet it is paired with (as below), or whose own IPv6 list holds its id. NULL and `[]` are none, never every
subnet; subnet 0 is never given by id; a value that cannot be read is none (`user.read_subnet_scope`, the one reader, also for a key: `api_auth.key_subnet6_ids`). An upgrade changes nobody's view: every stored list is NULL. The six layers: live (`subnet6_visible`, asked by every page,
route and REST route named below), persisted (migration 46, two columns; written by the Users page and the API keys page alone), derived (the session cache carries the list and a change of it moves `token_version` as a change of the IPv4 list does; `CallerSubnets` carries it to
`client_subject`, `timeline` and the Investigate page, and every copy of it keeps the type), delivered (the pages and the six IPv6 REST routes), restored (the Jen export is `SELECT *`, so the columns travel; an archive made before migration 46 has no such column and the restore leaves it NULL),
exported (the same export; `/metrics` is a whole-config surface and scopes nothing). Not in this rule, by decision: alert channels (RBAC-006) and the plugins DNS Sync, Host Watchdog and Switch Port Locator judge IPv6 through the pair only, and a single sign-on account gets no list of its own
(the claim map names IPv4 ids; the list an administrator set is never rewritten by a sign-in). The text below states the pair half, which is unchanged.

**IPv6 subnets have no scope of their own: one rule, one place (v5.68.0-beta.8 / Q143).** A user's scope is a list of
*IPv4* subnet ids, and IPv6 subnet ids are a separate numbering space, so a v6 subnet can only be judged through the v4 subnet
it is paired with (the third field of a `[subnets6]` line) — never by comparing its own id with that list, which is meaningless
when the numbers happen to match. The policy is stated once, in `jen/services/access.py`: an unrestricted user (a superadmin,
or an account with no subnet list) sees every v6 subnet Jen knows; a **paired** v6 subnet is accessible exactly when its
v4 subnet is in the user's list; an **unpaired** v6 subnet has no v4 side to inherit from, so it is for unrestricted users
only; a v6 subnet that is not in Jen's map is accessible to no one. Four names carry it — `subnet6_visible()` (pure, for the
Flask-free services that are handed a scope), `can_access_subnet6()`, `accessible_subnet6_map()` (the only v6 map a template
or loop may be given — never `extensions.SUBNET6_MAP`) and `assert_subnet6_access()` (404; "no such subnet" and "not yours" are
the same answer, so a scoped user cannot probe which ids exist). A forbidden explicit `?subnet=` is a 404, never a fallback
to an "all" view. `tests/test_ipv6_access.py` runs every v6 surface against one topology that includes the cases an id
comparison gets wrong, and refuses the string `paired_subnet4_id` in `jen/routes` and `jen/services` except where the pairing
is written or displayed as configuration (and, since Q280, the column `subnet6_access` outside its readers and its two form writers). This is the same most-common-bug class as above: before beta.8 the v6 pages each
carried a private copy of the rule, and the ones that carried none (delete-reservation, the three subnet-edit routes, the
dashboard totals, the Subnets page) leaked.

**What the whole-tree hygiene audit of 5.68.0 settled (v5.69.0-beta.2, Q171).** Six rules, each held by a test named in `docs/SAFETY_INVARIANTS.md`.
(1) The settings that decide who the superadmins are - where Jen's own database and Kea's database point - and the restart that applies them are superadmin and step-up; an admin who could repoint
`[jen_db]` and restart would be whatever role that database says (RBAC-003). Creating a subnet, and the DDNS log tail and hostname lookup, need access to every subnet: a log has no per-line subnet
boundary and the lookup asks the DNS provider about any name, and the Verify tab resolves any name and address through the Jen host. An admin makes the MFA policy stricter and never less strict. (2) A password change ends every other session of the account: the cached session carries a fingerprint of the password hash it was
opened under and `load_user` compares it on each request; `token_version` only refreshes a cached role and subnet list and never ends a session (AUTH-001). (3) A request for an object the caller may
not see answers exactly as one for an object that is not there, on the v4 per-object admin routes as it already did on their v6 twins (RBAC-002). (4) IPv6 is behind the `ipv6_enabled` flag and not
behind a `[subnets6]` section: with the flag off the lease, device and reservation lists are the v4 page and every v6 write route is a 404. (5) A route never shows what a broad `except` caught - the
page gets a fixed sentence and the Jen log gets the exception (LEAK-001, sweep S11). (6) What root writes by pathname inside a service-writable directory is written by `mkstemp` + `os.replace`
(the updater's layout-check cache), and the legacy `sudo tail` is handed only a `*.log` under /var/log, the same wall the helper has.

**What the hygiene audit settled about data, the clock and alerts (v5.69.0-beta.3, Q172).** Every connection Jen opens runs in UTC (`SET time_zone = '+00:00'`
as `init_command` on the three pools, the three direct fallbacks and the export helpers): Python is UTC throughout and Kea writes `lease4.expire` in UTC, so `NOW()` in a query and
`datetime.now(utc)` are one clock whatever zone the database host is in (TIME-001). A Problems sweep is one transaction per server - events, the alert attempt of each due key and the
watermark - committed BEFORE the send, with only a delivered alert writing again, so a database failure after delivery is "attempted, outcome unknown" and never a second alert or a
second count of the same lines. The alert kinds that remembered their state in a Python variable (`stale_reservation`, `config_drift_*`, `kea_down`) keep it in `settings` and are judged by
what `send_alert` answered, like every threshold alert (ALERT-001); the first sweep after this release can re-send each of them once, because the old state was memory. A channel's
token, URL or password never lands in text. A change set keys its bookkeeping by server id (two servers may share a name). A plugin is registered whole or not at all (PLUG-001).

**Step-up auth (v5.17.0 / Q6).** A live session is not enough for the
routes that manage a user's own MFA (enroll a second factor, regenerate
backup codes, add/remove a trusted device, an admin's MFA reset).
`session["auth_at"]` records when a password (and MFA, if enrolled) was
last verified; `access.recent_auth_required(minutes=10)` sends a stale
session through `GET /auth/reauth` first. `session.clear()` runs before
every `login_user()` so a pre-auth session can't carry anything into the
authenticated one, and `/logout` is POST-only (a GET renders a confirm
page) so a link or prefetch can't end a session. `audit()` and the
rate-limit `clear_*` helpers write synchronously — a security event is
never lost to an unseen background-thread error.

**OIDC single sign-on is IdP-authoritative (v5.25.0 / Q21).** Once an
account is linked to an identity provider, its role is recomputed from
the token's claims on *every* login and overwritten in `users.role` —
Jen never trusts a stale local value over what the IdP says right now.
A repeat login is matched ONLY on `(auth_provider='oidc', external_id)`
— the IdP's own stable subject (`sub`) claim — never on username or
email. Usernames and email addresses are reassignable at most IdPs (an
employee leaves, their email gets recycled to someone else six months
later); `sub` is defined by the OIDC spec to never be reused, so it's
the only claim safe to treat as a permanent identity. This also means
Jen deliberately never auto-links an OIDC login to an existing local
account by matching username or email — doing so would let anyone who
can get a matching username/email registered at the IdP silently take
over a pre-existing local account. The one sanctioned link path is
manual: a superadmin enters the external ID by hand on the Users page,
after confirming it out of band. An OIDC-linked account's local
password is a random value generated once and immediately discarded —
`/login` refuses it before ever reaching the password check, with the
identical generic message a wrong password gets, so the login form
itself can't be used to discover which accounts are SSO-managed.

**Kea config history at rest (v5.20.0).** `kea_config_revisions` bodies
are encrypted (the same `crypto.py` Fernet key as MFA secrets and alert
credentials — §3.6) — a database dump alone doesn't hand over Kea DB
passwords, HA peer credentials, or DDNS TSIG keys. Above that, the
config-history and diff pages themselves mask those same secret-shaped
keys for anyone who can see them at all; only a `superadmin` can reach
the real, unmasked body, and only through the same step-up gate as
above (`@_recent_auth_required(minutes=10)`), with every unmasked
download written to the audit log. A viewer or admin sees the same
masked diff a superadmin does — the step-up boundary is specifically
"the real secret values," not "the config history feature."

**Whole-config surfaces vs per-object surfaces (v5.49.0-beta.2; unified into
`client_subject.authorize()` at v5.63.0, Q82).** Surfaces
that render the whole Kea config — config history, Doctor, Kea authoring, the
Servers config views — and **Trace**, whose source (Kea's log) has no per-line
subnet boundary Jen can trust — require unrestricted subnet access
(`current_user.all_subnets`). Every per-object surface — leases, reservations,
devices, Explain, Timeline, Reconcile — filters by subnet instead: a restricted user (or a subnet-scoped
API key) sees an object only when every subnet it belongs to is one they can
access, and rows that carry no subnet at all (audit and alert matches) are for
unrestricted callers only. The three policies this section names —
per-object filtering, "every subnet a client is known in" (`all_known`), and
unrestricted-only — now live in one function, `jen.services.client_subject.authorize(subject,
rule=...)`, instead of being reimplemented per caller: `per_object` wraps the
same judgment `filter_client_view` (below) always made, `unrestricted` is
Trace's own gate expressed as a reusable rule, and `all_known` is available
for a future surface that needs it, though none of Q82's own five refactored
consumers currently does.

**A client that moves subnets (v5.49.0-beta.4).** One MAC can have a device row
in subnet A, an active lease in B and a reservation in B. Authorizing on a
single "subject" subnet and then returning every object leaked B through A, so
`jen/services/access.py::filter_client_view` now judges the device, the lease
and the reservation each on its OWN subnet (Timeline and its API, the device
API, the Devices page's reservation lookup), recomputes the subject subnet from
what remains, and callers refuse only when nothing remains. Explain and Trace
keep their own rules (Explain rejects a subnet outside the caller's map; Trace
requires every subnet the client is known in). An unplaced device
(`last_subnet_id` NULL) belongs to no subnet a restricted user has: Global
Search, Devices edit/delete/bulk-delete and the API all treat it as
unrestricted-only.

**The event stream and Timeline (v5.42.0).** `jen/services/events.py` writes
one row per notable happening to the `events` table and hands the same event
to in-process subscribers (`jen.plugin_api.subscribe`). It is best-effort
telemetry: a failed row write or a raising subscriber is logged and never
propagates, and subscribers run on one shared bounded worker (v5.49.0-beta.2),
so a plugin can neither veto nor delay core behavior. The Timeline page
(`jen/routes/timeline.py`) gates the whole response on the client's subnet and
then each row on its own `subnet_id`; rows with no subnet at all — audit and
alert matches that merely mention a MAC or IP — are hidden from restricted
users, because their text can name a subnet the user cannot see.

**Plugin API v3 — emit, row actions, search providers, API-key routes
(v5.57.0).** `jen.plugin_api.emit` re-exports the same `events.emit()` core
code calls, so a plugin can now write to the stream, not just observe it —
gated to a `plugin.<plugin_id>.<name>` kind (refused, logged, never raised,
same contract as every other `emit()` failure mode) so a plugin can never
write a core-looking kind it didn't earn. `register_row_action` and
`register_search_provider` both run **with the caller's own session**
(the three row partials and the search page render them inline, in the
same request as everything else on the page) and are subject to the same
subnet rules as core content: Jen drops a search provider's row whose
`subnet_id` the caller cannot access, and for a restricted caller, any row
with no `subnet_id` at all — the plugin's own filtering is never trusted
alone (the same defense-in-depth rule as `filter_client_view`, above).
`api_key_required` (`jen/services/api_auth.py`, shared with
`jen/routes/api.py`'s own REST v1 routes) is the one way a plugin route
under `/api/v1/plugins/<plugin_id>/…` authenticates a Bearer key; it sets
`g.api_key` and refuses on 401/403, but a plugin route is still Jen code
running in Jen's process — it must scope its own queries by
`filter_subnet_ids(g.api_key, …)` itself, the same as any other API-key
route. `register_alert_type` merges into the same three dicts a core alert
type lives in (`jen/services/alerts.py`), so a registered type is
selectable, templatable and sendable exactly like a core one, with no
separate code path to keep in sync.

**Investigation providers (v5.68.0-beta.4, Q139).** `register_investigation_provider` runs on the same terms as the search
provider above — with the caller's own session, in the request — and adds a second place a plugin's own tables meet a restricted
caller. The seam is narrower here: the provider is handed the `ClientSubject` that `client_subject.authorize` already judged for
this caller (a deep copy, so it cannot edit what the page or the next provider sees), `/client` only asks providers at all for a
client the caller can place in a subnet they may see (the same `names_a_subnet` gate that makes a denial the same answer as
not-found), and `jen/services/investigation_providers.py` validates what comes back (length caps, a row cap, every `href` a
single-slash path inside Jen) rather than trusting the plugin. What a plugin looks up inside its own tables remains its own scope
duty, exactly as for a search provider, and every bundled provider is covered by the plugin authorization matrix
(`tests/test_authz_matrix_plugins.py`).

**A stored object is judged by its own subnet (v5.68.0-beta.11, Q146).** The rule the core already follows for a reservation, a
device or an alert row applies to what a plugin stores about a client: the subnet that decides whether a caller may see a stored row
is the subnet the row was stored in (for a switch position, the subnet of the switch). Where the client is now is a fact the page may
show, and only to a caller who may see that subnet; it never widens access. The first three providers (wol, presence, switchport
1.1.0) judged by the client's current subnet first, falling back to the stored one — Q100's precedence for a *wake* (an act on a live
host), applied to the *display* of stored data — so a favorite saved in B appeared to a caller scoped to A the moment the client
moved to A, and a switch's last five positions were printed without asking where each switch was. The harness of each carries the B
to A case, and the authorization matrix drives the three through a real `/client` request.

**Stored object versus live act (v5.68.0-beta.12, Q147).** Q146 applied that rule to the Investigation card and left the same three plugins'
pages, mutations, search providers and APIs judging by the client's current subnet; the rule now holds on every surface (the matrix
drives list, add, delete, move, search and API in both directions with one shared moved-client fixture, `tests/stored_object_fixtures.py`).
The distinction it needs is between two kinds of thing. A **stored object** (a favorite, a tracked device, a switch position) belongs to
the subnet it was stored in and is judged on that alone; where the client is now is derived at read time and shown only to a caller who may
see that subnet. A **live act** (a wake, a probe, a poll) acts on the device and is judged on where the device is now, because that is
where it lands; and it never borrows what a hidden stored object holds - a wake for a host whose favorite the caller may not see goes ahead
with no SecureOn password and no stored-subnet fallback, so no secret crosses a subnet boundary and nothing says the favorite exists.
A plugin column that an event rewrites to follow the client is not a stored subnet; Presence's `pr_tracked.subnet_id` is the owner subnet,
changed only by an audited move by a caller who can see both subnets.

**Two invariants the next review found were half-applied (v5.68.0-beta.14, Q149).** Each of the last three reviews found the second-order
consequence of the previous fix, so an invariant is now stated with every object and every surface it governs, and the failure path of each
check is a test case too. (1) **A persisted row's identity includes everything its access decision depends on.** The Problems alert was keyed
by subnet in beta.13 but the stored row was not: the unique key was (server, kind, client, address), so the same client's NAKs that name no
address in subnet B, B and A were ONE row whose subnet was reassigned to the newest event's while its count, times and alert state stayed -
B's history, and a qualification B earned, ended up on an A row and was retried there. Migration 33 adds `scope_key` (`COALESCE(subnet_id,
-1)`, because a NULL cannot be part of a unique key) to the key, no upsert assigns the subnet, and `collect` groups by it. (2) **A lookup that
raises is not "absent".** An authorization lookup that gates a write has three outcomes - found, not found, FAILED - and a failed one refuses
without writing or auditing anything. Wake & Actions' and Presence's existence lookups used to degrade to "no such row" on an exception, so with
the database failing for that one statement the route proceeded as a new object judged on the client's current subnet and the upsert rewrote a
row a hidden subnet owns (wol 1.1.3, presence 1.2.1; the other four bundled plugins were checked and have no such lookup).

**A writer scopes by the data it carries, and authorization and mutation are one transaction (v5.68.0-beta.15, Q150).** Two more instances of the
rules above that the next sweep found. (1) *Scope what you write by the data it contains, not by the client it is about.* Switch Port Locator's move
alert and Timeline event named two switches and two ports but were sent with the subnet of the CLIENT's lease, so the names of switches in subnets B and
C reached a channel scoped to A. Every read surface had judged a stored position by its switch's subnet since 1.1.2; the writer now does too (1.1.4): both
switches in one attributable subnet -> that subnet; different subnets or either unattributable -> subnet None, the alert sent `scoped=True` (channels with no
subnet scope only) and the event unrestricted-only - never a per-scope redacted copy. A Presence transition event now carries the tracking's owner subnet
(it carried none, so the owner-scoped user never saw their own device go online). (2) *A check and the write it authorizes are one transaction.* Wake & Actions
and Presence read the existing row on one connection, judged its owner, and wrote on another (`INSERT ... ON DUPLICATE KEY UPDATE`, `UPDATE ... WHERE mac=%s`,
`DELETE ... WHERE mac=%s`), so a row another admin created or moved in between was rewritten. Each now does both on ONE connection: the row is read
`SELECT ... FOR UPDATE`, judged on its own stored subnet, and written with the judged owner as a predicate (`subnet_id <=> owner`) and the count checked (an
UPDATE that changes nothing counts 0 in MySQL, so a 0 is resolved by looking again under the lock: only the same owner is a success); creation is a plain
`INSERT`, and a 1062 (or a 1213 deadlock between two inserts of one key) is handled by locking and judging the row that WON, never by an unconditional
`ON DUPLICATE KEY UPDATE`. wol 1.1.4, presence 1.2.2; the other four bundled plugins' upserts are unrestricted-only or poll-owned and carry no cross-scope
judgment.

**Providers run under a budget Jen enforces (v5.68.0-beta.11, Q146).** `jen/services/provider_budget.py` runs every search and
investigation provider on one shared pool of four threads inside a copy of the caller's request context (the same authenticated user
the page loaded). The request waits at most one second for the group, shows a provider that has not answered as "unavailable (over
1 s)" and goes on; a call still running cannot be stopped, so it keeps its slot, which bounds the damage a hung provider can do: eight
calls outstanding, then new ones are refused as "busy" instead of queueing. Before this the budget was a log line written after the
provider returned, and a provider that hung held the web worker for as long as it liked. **What is and is not guaranteed (v5.68.0-beta.22, Q157):** a page WAITS a bounded time for its
providers (one second for the group) and goes on; a provider that never returns keeps its thread - and its slot - until Jen restarts (a Python thread cannot be stopped), and once enough of them
hang every later provider call is answered "busy"/"unavailable" for the life of the process. Bounded waits, not termination; Health does not yet show the pool's saturation. Hung-provider
containment (an audit of every bundled provider's I/O for finite timeouts and a Health row on `provider_budget.stats()`) is a deferred candidate, not a feature.

**One identity, one place to resolve it (v5.63.0, Q82).**
`jen.services.client_subject.resolve()` is now the only place a typed
identifier (MAC in any separator style, IPv4, IPv6, DUID, or a hostname —
disambiguated against candidates when more than one client uses it) becomes
device + lease(s) + reservation(s) + v6 addresses. Before this, Timeline,
Explain, Trace and the client-shaped REST API each ran their own version of
that lookup, and every Q54–Q56 cross-subnet leak was two of them disagreeing
about the answer. The Investigation page (`GET /client?q=&tab=`) is the one
page built on it directly; Explain, Trace and Timeline keep their own
standalone URLs and their own routes still run their own authorization —
the Investigation page's tabs for those three embed the SAME already-tested
route's own result (via `hx-get` and each route's existing HX-partial
branch), never a second, re-derived copy of the same decision.

**IPv6 and DUID subjects, and the Changes tab (v5.68.0-beta.1, Q134).** `resolve()`
now takes an IPv6 address (through lease6, or a v6 reservation of it, to the DUID
that holds it) or a DUID (straight to its leases and reservation), gated on
`ipv6_enabled` like every v6 path. The MAC — the hardware address Kea captured on a
lease, else the one a DUID-LL/LLT embeds, labeled `mac_source` so the page says
which — carries the subject on into everything keyed by MAC, and Explain, Trace and
Config stay DHCPv4 engines that say so. `authorize()` judges a v6 lease or
reservation on its OWN v6 subnet's `paired_subnet4_id` (the rule Devices and global
search already apply; an unpaired v6 subnet is unrestricted-only), recomputes the MAC
from what survived (`mac_from_v6`, the one rule `resolve()` and `authorize()` share —
a MAC that only a hidden lease supplied is never handed on), and, when a v6 subject
was found only through objects the caller cannot see, drops its MAC, DUID, device and
v4 side exactly as a typed IPv4 address held through a hidden lease already does; the
one thing kept is the MAC embedded in a DUID the caller typed themselves.
The Changes tab (`jen/services/client_changes.py`) reads `kea_config_revisions`,
which is admin content, so it follows `/servers/<id>/config-history`'s own gate (an
admin with access to every subnet) and is not offered to anyone else; it compares
each of the newest 50 revisions of each server with the one before it over the
client's path only (subnet by id or CIDR, shared network, the pools its addresses fall
in, classes, its own config-file reservation, and — since v5.68.0-beta.11 — the service's
global DHCP settings: global options, lifetimes and timers, the reservation modes and
identifiers, the client-id handling; never loggers, control sockets, hooks, interfaces or
the lease database) and shows masked values.

**What Explain evaluates, and why-not (v5.68.0-beta.2, Q135).** The Explain engine
(`jen/services/dhcp_explain.py`) stays pure; `jen/services/explain_inputs.py` builds its client
from the MAC, the lease row, Kea's own log and what was typed, each input labeled by source, and
`jen/services/explain_context.py` is the one place that wires the read-only lookups the engine is
handed (pool occupancy and the holder of a reserved address, both fixed statements over `lease4`).
Two scope rules: a lease in a subnet the caller may not see contributes nothing to the inputs, and
a holder lease in such a subnet is dropped, never blanked; and Kea's log — which has no per-line
subnet boundary — is read only for an admin with access to every subnet, the Trace rule, through
the same helper-only `tail-log` op (no new helper op, no new sudo string), cached 30 s. What the
log carries at each level was measured on Kea 3.0.3, 3.2.0 and 3.3.1 by
`tests/kea_compat/test_log_levels.py` and is written into the user guide.

**Doctor and Trace are read-only views over data Jen already holds.** Doctor
(`jen/services/config_doctor.py`) is pure analysis of the config Jen already
reads from Kea. Trace (`jen/routes/trace.py`) reads the tail of the Kea log
through the existing helper `tail-log` op — deliberately not a packet capture,
so §3.3's narrow helper surface is unchanged.

**The authorization matrix is an enforced invariant, not a convention
(v5.62.1, Q81).** `tests/test_authz_matrix.py::SURFACES` proves every
diagnostic route — one that can resolve or display data about a single
client — refuses to leak another subnet's client through it. Nothing used to
stop the next such route shipping without a row in `SURFACES`; the comment
saying "adding a surface later is one row" was a convention someone had to
remember. `jen.services.access.diagnostic_surface` makes it mechanical
instead: every route it decorates is resolved, once, into
`access.DIAGNOSTIC_SURFACES` right after all blueprints register (Flask
defers a Blueprint route's endpoint/methods/rule until
`app.register_blueprint()` runs, so the triple can't be read at decoration
time), and `test_authz_matrix.py` asserts the decorated set and the set
`SURFACES` actually exercises are identical, in both directions — a
decorated route with no row, or a row whose route stopped being decorated,
both fail CI by name. A second scanner statically greps every route
function in `jen/routes/*.py` for a direct reference to a client table
(`lease4`, `hosts`, `devices`, `events`, `alert_log`) and requires it to be
either decorated or named in `ROUTE_ALLOWLIST` with a one-line reason — the
backstop for a route that touches client data but was never added to
`SURFACES` at all.

**Everything the resolver derives is judged, and plugin routes are inside the
invariant (v5.65.2, Q91).** Two seams were found by audit. `authorize(rule=
"per_object")` used to judge only the three object lists (device, leases,
reservations): the MAC an address resolved to, `holder_mac`,
`previous_holders`, `subnet_ids` and — worst — the MACs behind an ambiguous
hostname reached the page unfiltered, so a subnet-scoped admin could learn
another subnet's MACs by typing a shared hostname or an address in it. Now
`macs_for_hostname` filters every source by the caller's subnets (a row with no
subnet is for unrestricted callers only), an address held through a lease the
caller cannot see hides its holder and everything found through it, a global
(subnet-0) reservation is kept for everyone (it has no subnet to restrict on,
and Explain already shows it), and the page renders only `view.candidates`,
each candidate resolved and judged like a subject of its own; a denial and a
not-found are one message, so the page is not an existence oracle. Alert rows
carry no subnet, so the Overview's "last alert" is judged on the CLIENT, not the row
(v5.68.0-beta.1, Q134): it is shown to a caller who may see every subnet, and to a restricted
one only when the resolved view names a subnet they may see (`client_subject.names_a_subnet`) —
an alert about THEIR client — and what is shown is the alert's type, status and time, never its
message, which can name a subnet. Matching is on whole tokens (`10.0.0.5` no longer matches
`10.0.0.50`). The Alerts log and the dashboard's alert strip offer an Investigate link only to
unrestricted callers, because the identifier is read out of the message they are not shown. The Config and
Explain tabs evaluate only a subnet a lease, a reservation or an explicit
`?subnet=` fixes — otherwise they show a picker of the caller's subnets — and
capabilities are CONFIRMED (§3.14), never assumed. The second seam: the
diagnostic surfaces were collected inside `_register_blueprints`, before any
plugin registered a route, `diagnostic_surface` was not in `plugin_api`, and
the scanner read only `jen/routes`. Collection now runs after `load_plugins`,
`plugin_api` exports the decorator, and two static guards
(`TestEveryDiagnosticRouteIsAccountedFor`) require every route in the
diagnostic route files and every route a bundled plugin registers to be
decorated or named with a reason — "it calls a service" is no escape.
`tests/test_authz_matrix_plugins.py` runs the same B-marker matrix against a
second app with every bundled plugin enabled, with state checks for the routes
that write by id or address; a cell that fails today is `xfail(strict)` with the
release that fixes it. `plugin_api.can_access_subnet` /
`api_key_can_access_subnet` give plugins one answer for "no attributable
subnet": `None` is False unless the caller is unrestricted or opts out
explicitly — core's rule, instead of four plugins each writing
`if sid is not None and sid not in allowed` (which makes None mean allow).

**A fix to a definition is a fix to every use (v5.68.0-beta.18, Q153).** "This lease is current" is `state = 0 AND expire > NOW()`: Kea keeps a
state-0 row past its expiry until reclamation removes it, so `state = 0` alone calls an expired lease current. Q145 (beta.10) defined the
predicate and applied it to "every current-lease query named above" - a list written from one grep of `client_subject`, pinned by a guard over
three files - and twenty-five other queries in the tree kept the bare `state=0` (the default Leases view, every per-subnet count, the delete
safety check, the API summary, Reports, the snapshot that feeds history and the forecast, the alert lease map, the device scan, DDNS, the setup
wizard, three bundled plugins): an expired lease counted as active, as pool consumption and as a device that was "seen". The definition now lives
in one Flask-free module, `jen/services/leases_sql.py` (`ACTIVE_LEASE4/6`, `active_lease4('l')` for an aliased table, `NOT_ACTIVE_LEASE4/6`), and
`tests/test_active_lease.py::TestTheWholeTreeHasOneSpelling` parses EVERY Python file under `jen/` and `plugins/` and fails on a SQL string that
spells `state = 0` / `state != 0` by hand - the allowlist (`HISTORICAL`) holds the deliberately historical queries, each with its reason, and a
stale entry fails too. Plugins receive the constants through `jen.plugin_api` only. The rule for the next definition: a change to what something
MEANS carries the repository-wide grep of its uses as a deliverable (the count goes in the report) and a source test over the whole tree, never
over a file list.

**The subnets themselves are scoped, and the oracle rule reaches Explain (v5.68.0-beta.21, Q156).** `/about` printed every configured subnet's id, name, CIDR and
active-lease count to any logged-in user - the authorization matrix had allowlisted it as "no per-client fields", which was true and was not the rule: the
subnets are the thing scoped, not only the rows about clients. It iterates `current_user.filter_subnet_map` now (the lease counts are taken only for those), and
the matrix entry says so. The Explain route filtered a client's RESERVATIONS after it had chosen the subnet from them: a MAC whose only reservation sat in a hidden
subnet chose that subnet, was refused ("You do not have access to that subnet") and got a different page from a MAC nobody had ever seen. `usable reservations`
(global, or in a subnet of the caller's) are computed before the choice and are the only reservations the route knows, exactly as `usable_lease` is for leases
(Q145); `TestAReservationInAHiddenSubnetIsNotAnOracle` renders both and compares the pages.

**The six layers of a contract (v5.68.0-beta.19, Q154).** A Q that introduces a contract - "pool consumption is the active leases inside the pool union",
"a threshold alert has a transition state", "every secret is written private" - used to apply it to the layer the bug was found in, the LIVE page, and
the next review found the same contract false one layer down, three betas in a row (beta.18's three contracts each had a live-page fix and a
stale persisted, derived, delivered or restored twin). A contract has six layers, and the last step of every Q that states one - and the first
of every audit - is to name, for each, where it is true and which test says so: (1) **live** - the page or job that computes it now; (2) **persisted**
- what is stored (`lease_history`); (3) **derived** - what is computed from the stored thing (Health, the forecast, the forecast alert, Prometheus,
Reports, the dashboard history); (4) **delivered** - did anyone receive the alert (an alert marked handled when no channel took it is not handled);
(5) **restored** - the recovery tool writes the same secrets the installer and the app do, under the same discipline; (6) **exported** - the backup,
the support bundle, the API. Beta.19's own count for beta.18's contracts: pool consumption - live (alerts, dashboard, API: beta.18), persisted
(`lease_history.pool_used`, migration 34), derived (Health, forecast, forecast alert, Prometheus, Reports, dashboard history: `tests/test_pool_used.py`'s
nine surfaces), exported (the support bundle carries `peak_pool_used`); alert transition state - live, persisted (settings), delivered
(`notified`, backoff retries); private writes - live, installer, restored (`jen/tools/restore.py`).

**A lock is an inode (v5.68.0-beta.20, Q155).** `flock` is held on the file a descriptor points at, not on a name, so a lock "repaired" by renaming a fresh
file over its path is a SECOND lock: an installer still holding the old inode and Jen locking the new one both held "the" lock, and the lost update the
lock exists to prevent was back (beta.19's `_replace_lock_with_private_file` did exactly that, and the reviewer confirmed the kernel behavior). The rules now:
a lock file is OPENED ONCE, with `O_NOFOLLOW`, by one primitive - `tools/private_write.py take_lock` on the installer's side (`--hold-lock`, a coprocess that
prints `locked` and keeps the flock until it is signaled or the installer dies) and `config._open_lock` on Jen's - and an existing file is normalized IN PLACE
(`fchown` to the service user, `fchmod` 0600 on the open descriptor; neither drops an flock; a file with more than one link or that is not a regular file is
refused). A file Jen cannot open refuses the save with the exact fix (`chown <service user>; chmod 600` on the same inode) - no `-L` test followed by an
`exec {fd}>>`, no `install` of a new file, no rename. `tests/test_config_file_lock.py::TestTheLockFailsClosed` holds the flock from a child on inode A and
makes the file unopenable: the save is refused, the inode number is unchanged, the config is unchanged until the holder exits.

**An invariant is enforced at the choke point its writes pass through, not on a list of callers (v5.68.0-beta.28, Q164).** Beta.27 asked "may this server's connection change?" on three routes; an enumeration of the tree then found SIX paths that write the same keys through `AppConfig` (the Kea page, the SSH page, Additional Servers, the setup wizard's connect and SSH steps, and the two direct-socket routes) and THREE writers that erase the investigation marker from the Kea FILE without being investigation logging. The identity invariant now has exactly two choke points - `AppConfig._write_parser` for `jen.config` and `kea_host.apply_config` for the Kea config file - and the whole-tree source tests (`tests/test_identity_guard.py`) are what keep it that way. The mechanism, the lock order and what it cannot cover are in section 6, "A server's identity is enforced where the writes go".

## 3. Deliberate trust boundaries

These are places where Jen makes a conscious security tradeoff rather
than an oversight. Documenting them here so future changes are informed
decisions, not accidental regressions.

### 3.1 The self-update triggers (no sudoers grant since 7.1.0)

Jen's own box has **no sudoers entry** (v7.1.0-beta.3, Q213). Until then `jen-sudoers` granted
`www-data` three passwordless commands: restart Jen, start `jen-update.service`, start
`jen-plugin-install.service`. Each was fixed and took no input. None needs `sudo`:

- **Restart.** `jen.service` has `Restart=always`. Jen sends SIGTERM to its own gunicorn master
  and systemd starts it again (`runtime.restart_service`), the mechanism a container always used.
  Under the fallback server (`run.py` sets `JEN_SERVER=werkzeug` when gunicorn cannot load) there
  is no master: Jen ends its own process and signals nobody.
- **Update, plugin install.** Jen creates an empty request file in `/run/jen`, its unit's runtime
  directory (`RuntimeDirectory=jen`, mode `0700`, `www-data`): `update.request` or
  `plugins.request` (`jen/services/privileged.py`). A systemd **path unit**, `jen-update.path` or
  `jen-plugin-install.path` (`PathExists=`), starts the matching `oneshot` unit.

The request file carries nothing. Its existence is the whole request, exactly what the `sudo`
command was. The two units still run `/usr/local/sbin/jen-update-root.py` — owned `root:root`,
mode `0700`, **outside** every directory `www-data` can write — the first with no arguments
(re-derives "the current latest release" from the pinned `ltkojak/jen-kea` GitHub repo, verifies
the tarball's SHA-256 against the published `SHA256SUMS`, and only then installs — see §6 for
the staged/rollback flow), the second with exactly one fixed flag, `--plugins` (re-derives a
requested plugin install/removal from `plugins/registry.json` the same way — see §3.10).

**Root's first act is to remove the request file** (`consume_trigger`), before it reads the
layout or anything else that can make it exit. `/run/jen` is the service user's directory, so
nothing in it is trusted: root opens the directory without following a link, the name is fixed,
and the entry is removed through that handle whatever it is (a file, a symbolic link, a
directory). A path unit is level-triggered: a request that outlived its run would start the unit
again until systemd failed the path unit. So a request root cannot remove STOPS the root script
(`consume_trigger` answers `failed`, `main` exits 1) before it acts on anything.

**The transition.** An in-app update from an earlier release is run by that release's root
script, which knows no path unit. So `privileged.request` asks systemd whether the path unit is
active and, while it is not, runs the earlier `sudo` command; the grant is still on such a box.
The new root script installs and enables both path units at the start of every run and removes
`/etc/sudoers.d/jen` only once systemd says both are active (`converge_triggers`): the grant goes
after its replacement works, never before. `jen.service` runs that step itself, as root,
before every start (`ExecStartPre=-+... --converge-triggers`: no path on the command line, the
layout checked first, never fatal), so a box updated in place converts at the restart that ends
the update. It does not depend on `sudo`: on Ubuntu 22.04 `sudo` is refused inside the unit
("no new privileges"), which CI's 22.04 leg showed. Jen also asks once at startup through the
earlier grant where that works (`converge_at_startup`). `install.sh` does all of it in one step,
and `uninstall.sh` removes the path units at every level, as it removes the sudoers entry. Health shows a path unit that
is not watching (`privileged_triggers`). The `sudo` strings left under `jen/` for Jen's own box
are in `jen/services/privileged.py` and nowhere else
(`tests/test_sudoers_command_matching.py` walks the whole tree).

**Why this is the boundary:** even a fully-compromised `www-data` can
only trigger "install whatever GitHub currently publishes as latest"
or "(re-)install/remove the plugin whose id is in this marker's
filename, whatever `plugins/registry.json` currently says about it". It
cannot pass a version, a URL, a checksum, or any file content into
either privileged step, because nothing it controls reaches that
script as trusted input — see §3.10 for exactly what a plugin-install
marker is (and isn't) trusted for.

**History — why it looks this way (v5.2.6):** the previous design had
`www-data` write `/tmp/jen_update_install.sh` and `sudo` it. Since
`/tmp` is world-writable and `www-data` was the exact account allowed to
write that exact path, any code execution as `www-data` was root — the
sudoers rule couldn't tell "content the update flow verified" from
"content something else wrote". Moving the whole pipeline into a
root-owned script that takes no trusted caller input closed that; the
same request/execute split was applied again in v5.27.0 (§3.10) for
plugin installs, the one place that gap still existed.

**What this means for any future change:** rule 8 in `CLAUDE.md` — Jen's
own box gets no sudoers line, and this section is updated with any change
to a trigger. Never give a request file a content that root reads, never
add a parameter to either unit, nor derive a decision from the *content* of
any file `www-data` can write — a plugin marker's filename (which
plugin id, which action) is the only thing read from it, never its
bytes.

**Stated invariant (v5.67.0-beta.7, Q119): root never imports the `jen`
package.** `install.sh`'s own `verify_install()` used to call
`"$PYBIN" -c "from jen import create_app; …"` unwrapped, as root, to
syntax-check templates and modules — but `create_app()` calls
`load_plugins()`, which imports every enabled plugin out of
`$CONTENT_DIR/plugins`, a directory the *service user* owns. A
compromised service account that planted a plugin there got it imported
as uid 0 on the next `install.sh` run (upgrade, `--unattended`,
`--repair` all reach `verify_install()`). Fixed: both checks run through
`runuser -u "$JEN_USER"`, exactly like the existing DB-seeding step that
already called `create_app()` correctly. The only Python `install.sh`/
`uninstall.sh` ever run directly as root is `jen-update-root.py` itself
— a dedicated, pure-stdlib script that never imports `jen` at all — and
`jen.tools.restore` (invoked by `sudo ./install.sh --restore`/
`--rollback`), which genuinely needs root for `os.chown`/`systemctl` and
is its own, separately-reasoned-about trust boundary (§6.2), not an
inline snippet. `tests/test_no_root_jen_imports.py` scans every inline
`-c "..."` python invocation in both scripts and refuses one that
imports `jen` (statically or via `__import__`) without `runuser`.

**The restore tool writes under the same discipline as the installer (v5.68.0-beta.19, Q154).** `jen.tools.restore` runs as root and was the one writer
exempt from it: `write_bytes` then `chmod` (so under the installer's umask 022 a previously absent SSL/SSH/MFA key was born 0644 until the chmod), a symlink
the service account had left at a live path was followed by root, a kill mid-write truncated the live file, and a failing `chown` was a printed warning.
`_restore_private` is now the only way it writes a file - `_write_file`, `_copy_file` and `_restore_tree` (the rollback) all call it: the destination must be
under the restore root (`/etc/jen` or the content directory) with no symlink component below it, and a symlink or non-regular file at the destination is
refused (`RestoreRefused`), never followed; a unique `O_CREAT|O_EXCL|O_NOFOLLOW` 0600 temp in the destination's own directory; the source streamed in 1 MiB
chunks and fsynced; the recorded owner applied to the open descriptor with `fchown` (a failure ABORTS the restore - a secret owned by the wrong account is not
a restore) and then the mode; `os.replace` and an fsync of the directory, so the path is the old file or the complete new one. The allowlist entry that exempted
`restore.py` from `tests/test_private_files.py`'s source scan is gone.

`jen-update-root.py` must never derive a decision from `sys.argv`
reachable through the two units above beyond the fixed `--plugins`
dispatch (`tests/test_jen_update_root.py` pins this). `--check-layout`
and `--write-layout-markers` (v5.67.0-beta.5, Q117 — see "Relocatable
install" below) are a deliberate, narrower exception to that rule's
*spirit*, not a loophole in it: neither is ever reachable through the
trigger at all (`--converge-triggers`, v7.1.0-beta.3, is a third of the
same kind). The two systemd units' `ExecStart` lines are pinned
byte-for-byte (no argv, or exactly `--plugins`), and
the installed script is `root:root` mode `0700`, so a compromised
`www-data` cannot exec it directly with *any* argv, pinned or not.
Only a human already running `install.sh`/`uninstall.sh` as root
(`sudo ./install.sh`, `sudo ./uninstall.sh`) ever calls either flag — a
direct function call from an already-root process, not a privilege
escalation path. A genuinely new sudoers-reachable flag is still held
to the original, stricter rule.

**systemd sandboxing (v5.17.0 / Q6 6E).** `jen.service` runs with
`ProtectSystem=strict` (only `/etc/jen` and `/var/lib/jen` writable —
`/opt/jen` is read-only since v5.13.0), `PrivateTmp`, `PrivateDevices`
and the `Protect*` / `Restrict*` family. It deliberately does **not**
set `NoNewPrivileges`, `CapabilityBoundingSet` or `ProtectProc`: since
v7.1.0-beta.3 Jen's own box needs no `sudo` (§3.1: a restart is a signal
and an update or a plugin install is a request file), but a box updated
in place whose path units are not installed yet still falls back to the
earlier `sudo` command once, and that needs the setuid transition. `jen-update.service` — the root updater —
is intentionally left un-sandboxed; it writes `/opt/jen` and
`/usr/local/sbin`. `tests/test_service_hardening.py` pins both.
`jen-plugin-install.service` (§3.10) is the same shape for the same
reason — it also writes under `/opt/jen` as root — but isn't itself
covered by that test, since it's a plain `ExecStart` of the same
already-hardened script with a different flag, not a second
independently-configured unit.

**Release channels (v5.32.0).** The root script decides *which* release
to install from two inputs it reads itself: GitHub's release list and
`[updates] channel` in `/etc/jen/jen.config` (`stable` or `beta`,
anything else read as `stable`). The web process writes that key
through `AppConfig` and offers the same release on the Updates page,
but nothing the web process says reaches the root side — the channel
lives in the INI precisely because the script reads the INI and never
the database. A beta is filtered by GitHub's `prerelease` flag, which
only the release workflow sets (any tag with a prerelease suffix); the
signature and checksum verification below is identical for both
channels. The version grammar and the picker are one block of code in
`jen/version.py`, embedded byte-for-byte in the script and diffed by a
test, so the two sides cannot drift on what "newer" means.

**Relocatable install (v5.67.0, Q114): where root's paths come from is
its own trust boundary, separate from `jen.config`.** `install.sh` can
put the app tree, `/etc/jen` equivalent and data directory anywhere
(`docs/installation.md` Method 1c) instead of the historical
`/opt/jen`/`/etc/jen`/`/var/lib/jen`. That choice has to reach
`jen-update-root.py` somehow — but `jen.config` is exactly the wrong
place to read it from: unlike the update channel above, a *path* is
something the root side then trusts absolutely (it's about to `chown`,
extract a tarball, and write a systemd unit there), and `jen.config`
lives inside `/etc/jen`, which is `chown`ed to `www-data`
(`install.sh` — see §6.1). Reading a layout path from it would let a
fully-compromised `www-data` redirect root's own writes anywhere it
chose, defeating the entire boundary this section exists to describe.

The layout instead lives in `/etc/jen-layout.conf` — root:root, mode
`0644`, and deliberately **outside** `/etc/jen` itself, so nothing
`www-data` can write is ever in the path root reads to find out where
things are. `install.sh` writes it once, at first install; every later
`--upgrade`/`--repair`/`--configure` run and every invocation of
`jen-update-root.py` read it back (`load_layout()` there; rule 8 still
holds — this is a fixed path the script reads itself, never an
argument, exactly like the channel above). Absent means the historical
defaults, unchanged for every install made before this Q. Present but
failing validation (wrong owner, a symlink, group/other-writable, a
value outside the shared rules `docs/installation.md` Method 1c and
`docs/ARCHITECTURE.md` §6.1 describe) is a hard refusal — logged and a
nonzero exit from `jen-update-root.py`, `fatal()` from `install.sh` —
never a silent fallback to the defaults, the same fail-closed posture
as the checksum/signature checks elsewhere in this section.

**ONE checker (v5.67.0-beta.5, Q117).** A ChatGPT review of
5.67.0-beta.3, confirmed by Fable against the shipped commit, found
`install.sh`'s own bash copy of the path-validation rules had already
drifted from `jen-update-root.py`'s Python copy: the bash side's
forbidden-prefix list let `--config-dir /etc` or `--app-dir /usr`
through, both of which then got recursively `chown`'d/`chmod`'d by
`install_files()`. The fix was to delete the bash copy outright —
`install.sh` and `uninstall.sh` now both call
`jen-update-root.py --check-layout --for {install,upgrade,uninstall}
[--app-dir X --config-dir Y --data-dir Z]` (install.sh's own copy,
already running as root; uninstall.sh's installed `/usr/local/sbin`
copy) and treat its stdout/exit code as the single source of truth —
see the exception carved out for this in "What this means for any
future change" above. The contract this one checker enforces:

- **A dedicated directory, not just "not obviously wrong".** Every FHS
  shared root (`/etc`, `/opt`, `/usr`, `/usr/local`, `/var`, `/var/lib`,
  and the rest of the list in `jen-update-root.py`'s own
  `_LAYOUT_SHARED_ROOTS`) is refused outright, exact match — a sibling
  like `/optional-thing` is unaffected. A conservative path grammar
  (letters, digits, `.`, `_`, `-` per segment, 200 characters) closes
  the specific injection surface `install.sh` already has into a layout
  path: `sed -e s#@@APP_DIR@@#$INSTALL_DIR#g` when rendering
  `jen.service` (a `#` or `&` rewrites the sed expression), `%` as a
  systemd specifier, a space splitting `ExecStart`.
- **Every existing ancestor must be root-owned and not group/other-
  writable — a hard refusal, no CI-driven exception.** Q114 downgraded
  the writable case to a warning because GitHub's hosted runner ships
  `/opt` mode 777; that was wrong — a writable parent lets a local user
  rename the root-owned child aside and plant a symlink in its place for
  the next privileged run to follow, which is exactly the attack this
  check exists to close. The CI accommodation now belongs in CI itself
  (`.github/workflows/tests.yml`'s `install` job hardens `/opt` to 755
  before using it; `install-layout-negative` proves the refusal still
  fires against a 777 ancestor). `app_dir` itself (once it exists) gets
  the same treatment on every privileged run, not just at first
  install — `config_dir`/`data_dir` are intentionally `www-data`-owned
  (§6.1) so this direct check is `app_dir`-only; their safety comes from
  the ancestor walk and the marker below.
- **The dedicated-directory marker.** A layout target for a *fresh*
  install must be absent, an empty directory, or already carry a
  `.jen-directory` marker (`role`/`version`, plain `key = value` text,
  root:root 0644, same trust level as the layout file) — never a
  directory with unrelated real content, silently reused. A genuine
  pre-Q117 install has no marker yet: `--for upgrade`/`--for uninstall`
  recognize one by the same content each role's own install step always
  puts there (`config_dir` has `jen.config`; `app_dir` has `releases/`
  or a flat `run.py`; `data_dir` has `icons`/`branding`/`backups`/
  `keys`) and retroactively stamp the marker the first time they see it.
  An unrecognized, unmarked directory is tolerated on `--for upgrade`
  (refusing every upgrade until a human intervenes would be its own
  outage) but refused outright on `--for uninstall` (destructive, so it
  never guesses). `install.sh` itself stamps a fresh install's markers
  once `install_files()`/`migrate_content()` have actually created the
  three directories (`--write-layout-markers`, called after the
  install's own `--check-layout --for install` ran — that call is
  necessarily *before* anything exists, so it never writes a marker
  itself). A box from before Q114 has no layout file yet but a real,
  non-empty `app_dir`: `install.sh` detects that and sends `--for
  upgrade` rather than `--for install`, since the latter's absent/
  empty/marked rule exists only to stop a *fresh* install from silently
  reusing unrelated content.

  **What the marker is for, and what it is not (v5.67.0-beta.7,
  Q119).** It defends against an *operator's own mistake* — pointing a
  fresh install at a directory that happens to already hold unrelated
  content, or at the wrong pre-existing Jen directory during a recovery.
  It is **not** a defense against the *service account*: `config_dir`
  and `data_dir` are deliberately `www-data`-owned (so Jen itself can
  write `jen.config`/user content there), which means `www-data` can
  always delete or recreate `.jen-directory` outright. What the marker's
  write path (`write_layout_marker()`) *does* defend against is a
  narrower, sharper attack: a compromised service account planting
  `.jen-directory` as a *symlink* to a root-owned file elsewhere
  (`/etc/sudoers.d/jen`, `/etc/shadow`) so that the next privileged
  write through that name corrupts the symlink's target instead of the
  marker itself. `write_layout_marker()` refuses outright if anything
  already at that name isn't a plain regular file, and writes through a
  sibling `tempfile.mkstemp()` + `os.replace()` rather than opening the
  marker's own path directly, so even a symlink planted in the TOCTOU
  window between that check and the write is replaced, never followed.

`tests/test_layout.py` exercises `install.sh`'s own glue (argument-
building, key=value parsing, refusal pass-through) against a stubbed
checker; `tests/test_jen_update_root.py` exercises the real validation
rules — grammar, shared roots, nesting, ancestor ownership, the marker
contract — against real temp dirs.

**Secrets are private from their first byte (v5.68.0-beta.15, Q150).** `jen.config` (every database password and API credential), the SSL private
key and the Fernet key used to be written with `open(tmp, "w")` and tightened with `chmod` afterward: created with the process umask (0644 under
systemd's default 0022), the secret written into it, and only then restricted. Nothing closed the window: `/etc/jen` and `/etc/jen/ssl` are
created by `install.sh` with `mkdir -p` under the default umask, which makes them 0755 on a stock install, and owned by the service account (this paragraph said 0750 until 7.1.0-beta.10;
the executing pass on v7.1.0-beta.9 measured 0755, row AZ3). A file under them is as private as its own mode and no more. `jen/services/private_files.py::write_private_file` is the
discipline in one place and is the same one the Kea-host helper uses for every file it writes (§3.3): a unique `O_CREAT|O_EXCL|O_NOFOLLOW` temp in the
target's own directory, mode 0600 from the first byte, written and fsynced, the FINAL owner and mode applied to the descriptor (never to a path another
process could swap), then `os.replace`. A file meant to be 0640 (the Flask secret key, the SSL key) is 0600 until it is complete. `run.py` sets
`os.umask(0o077)` first thing in `main()` (Docker and a hand-run server have no unit) and `jen.service.template` carries `UMask=0077`, so anything else the
service creates is private to it by default. The root self-updater and the plugin installer are separate units with their own umask and are NOT given
it (it would make every file they install unreadable to the service user; `tests/test_private_files.py` asserts that). The proof is a directory
watcher: it stats every entry of the directory in a tight loop while each real writer runs 300 times under umask 022, and no entry is ever seen with a
group or other bit before it is complete. A source test refuses a new write-mode `open()` / `Path.write_*` in `jen/` that is not on its reviewed list.

**What root trusts, and from where (v5.68.0-beta.16, Q151).** `$CONFIG_DIR` and `$CONTENT_DIR` are SERVICE-OWNED (§6.1): the service account can
plant any file or symlink in them. Two rules follow for everything the root installer and updater do, and `tests/test_invariant_sweeps.py` (S1, S9)
enforces them over the whole repository: **(1) root never copies, executes or installs anything into the app tree (`$INSTALL_DIR`, `/usr/local/sbin`,
`/etc/systemd`) from under those directories** - its inputs are the release tarball and its own snapshots, which live in `$ROOT_ROLLBACK_DIR`
(`$INSTALL_DIR/.rollback`, root-owned, go-rwx). The upgrade snapshot of `run.py` and the `jen/` package used to be written to `$CONFIG_DIR/backups` and a failed upgrade
`cp`ed it back as root (Q119 moved only the `ext.*` snapshot and called it closed): a compromised service account that planted a `run.py` there had it installed
by root. Now the snapshot is taken with `cp -a --no-dereference` from a source whose real path is verified to be under `$INSTALL_DIR`, and the rollback
(`_trusted_snapshot`) refuses one that is not root-owned, is a symlink, contains a symlink, or is not under `$ROOT_ROLLBACK_DIR`; snapshots a pre-5.68.0-beta.16
install left in `$CONFIG_DIR/backups` are no longer removed (v5.68.0-beta.20, Q155: root deletes nothing under a service-owned tree - the two `rm -rf` cleanups
that ran there were the leftovers' last use of it); the `jen.config.*.bak` copies are written under `$ROOT_ROLLBACK_DIR/config/` (root-owned 0700) and an existing
`$CONFIG_DIR/backups` is left exactly as it is and never read by root. **Root-side writers walk by directory descriptors (v5.68.0-beta.20, Q155).** `tools/private_write.py
--trusted-root DIR` and the restore tool's `_restore_private` open the root once and every component below it with `O_DIRECTORY | O_NOFOLLOW` relative to the previous
descriptor (created when absent); the temp, the lstat of the destination, the rename and the directory fsync are all relative to the LAST descriptor, so nothing is
looked up by pathname after it was checked: a symlink at any component is refused, and a directory swapped for a symlink while the write is in flight is refused
before the rename (the descriptor's directory is compared with what the path now names). The earlier version resolved the parent of the destination by pathname at the
moment of `open` and `rename`, so a symlink the service account planted at `$CONFIG_DIR/backups` was followed by root. **(2) a secret root writes into those directories is written private from its first byte** through `tools/private_write.py` (shipped in the tarball; the
installer's `_private_write`): a symlink at the live path is refused, a unique `O_EXCL` 0600 temp in the same directory, fsync, owner and mode on the descriptor
(a failing chown aborts), replace - the same discipline as `jen/services/private_files.py` and the Kea helper's `_install_private`. `write_config` used `cat >` under
umask 022 (created 0644, followed a planted link, tightened after every password was in it) and copied the backup with `cp`; both go through the tool now. Docker's
bootstrap (`run.py::_build_config_from_env`) writes through `write_private_file` (a crash mid-write leaves no live file, so the next launch regenerates it) and Docker's
`.env` is written under `umask 077`.

**A set of files is installed all-or-nothing, and a live file is never moved away first (v5.68.0-beta.16, Q151).** `certs.write_atomically` did `os.replace(live, live + ".prev")` BEFORE the
replacement existed (a failure right after left no live file at all), the HTTPS upload wrote certificate, key, CA bundle and combined chain one after another, and
`kea_tls.commit_rotation` promoted the Kea CA's four staged files one by one - after the remote servers had already moved to the new CA - so a failure at any step left a mixed or
missing set (a new key beside an old certificate: gunicorn refuses to start). `certs.commit_file_set(members, keep_prev=True)` is now the ONE place a set is installed and the only
place a `.prev` is made (S2): STAGE every member (a unique O_EXCL 0600 temp, final mode applied), SNAPSHOT every live member into memory without moving it and write `<name>.prev` as a
COPY, REPLACE each in order; on any failure every member already replaced is put back byte-for-byte (one that did not exist is removed), every staged temp is removed, and the
error is re-raised - or an OSError naming every path now wrong if a restore also failed. `write_atomically` is a set of one. The failure injection breaks the install before and
after every member in the staging, in the `.prev` copy and in the replace, and after each asserts the live set equals the original and no key/certificate mismatch exists. **What is and is not guaranteed (v5.68.0-beta.22, Q157):** the set is
all-or-nothing against every failure the code can HANDLE - an exception between two replaces, a failed `chown`, a full disk - and it restores what it replaced. It is not crash-consistent: a SIGKILL,
power loss or OOM-kill BETWEEN two `os.replace` calls leaves a mixed set on disk with nothing to finish or revert it at the next start. A durable journal (`<dir>/.jen-tx`: the previous and the new
generation, fsynced before the first replace, removed after the last, read by startup and by the helper's next op) is the deferred candidate that would close that window; until then a mixed set is
recovered from the `.prev` copies the commit leaves (`docs/troubleshooting.md`).

### 3.2 SSH host-key verification (trust-on-first-use)

Every outbound SSH connection Jen makes (`subnets.py`, `ddns.py`,
`servers.py`) uses trust-on-first-use: the first connection to a new
host is accepted automatically and the key is persisted
(`/etc/jen/ssh/known_hosts`), but a *changed* key on a later connection
to a previously-known host is rejected. This is implemented via two
shared helpers in `jen/services/auth.py` — `ssh_cli_opts()` (for plain
`ssh` CLI calls, using `StrictHostKeyChecking=accept-new`) and
`paramiko_load_known_hosts()` (for paramiko-based connections, pairing
`AutoAddPolicy()` with an explicit load + `save_host_keys()` after
connecting).

**Why not strict verification with pre-shared keys:** this would require
an out-of-band step to get each Kea server's host key onto Jen before
first use, which is real setup friction for a homelab tool whose main
value proposition is being easy to stand up. TOFU is the standard,
accepted middle ground (it's what `ssh` itself defaults to for a human
operator).

**What this means:** an attacker positioned to MITM the *very first*
connection to a given Kea server (before Jen has ever talked to it)
could plant a malicious key that then gets trusted permanently. On a
private homelab LAN this is a low-realistic-risk scenario. If Jen is
ever deployed somewhere the network path to Kea servers isn't fully
trusted, that assumption should be revisited.

### 3.3 SSH-based config push instead of native Kea config management

Jen changes Kea configuration over SSH — it edits the on-disk config
file, tests it with `kea-dhcp4 -t`, and only replaces the live file
(after a backup) if the test passes. It does **not** use Kea's Control
Agent API for config changes: a live-only API change is lost on Kea's
next restart unless something also rewrites the file, so editing the
file directly and testing before committing is more robust for Jen's
use case (persistent, restart-safe config). The tradeoff is that this
is more fragile to Kea version changes than native hook-based
integration would be — if Kea's config format or CLI flags change,
Jen's logic has to be updated to match.

*Round 12 (Q211, design only): the reason in the first paragraph is answered by `config-write`, which the compatibility suite proves persists across a restart on Kea 3.0.5, 3.2.1 and 3.3.3 - see §3.17. Until a release builds on it, everything below is how Jen pushes configuration.*

**How the push happens (v5.11.0 — `jen-kea-helper`).** Every Kea-side
operation Jen performs — read a config, `kea-dhcpX -t` a candidate,
replace the live file, restart/enable/disable a daemon, tail a log,
install a Kea package — goes through a fixed-function helper on the Kea
host. `service` is one of `dhcp4`, `dhcp6`, or (v5.23.0) `d2`
(kea-dhcp-ddns) everywhere one of these ops accepts it:

- `jen-kea-helper` is a small pure-stdlib script installed at
  `/usr/local/sbin/jen-kea-helper`, owned `root:root` mode `0755`.
  `www-data` cannot read or modify it.
- Jen invokes it as `sudo -n /usr/local/sbin/jen-kea-helper <op>` with
  one JSON object on stdin; it replies with one JSON object on stdout.
  It **never executes anything it is handed** — stdin is data only.
- The **one** Kea-side sudoers line is
  `youruser ALL=(root) NOPASSWD: /usr/local/sbin/jen-kea-helper`. The
  bare command (no argument list) is deliberate: the control is the
  helper's own op allowlist and path walls (config files must sit
  directly in `/etc/kea` or `/usr/local/etc/kea` and match
  `*.conf`; logs must resolve under `/var/log` and end `.log`), not
  sudo's argument matching.
- **The invariant is now "no *unverified* self-update", not "no
  self-update at all" (v5.66.0, Q103).** The original v5.11.0 design had
  no `update` op whatsoever: "Jen writes a file the Kea host then runs
  as root" was exactly the capability being removed, and letting the
  helper update itself — trusting whatever Jen sent — would put it
  straight back. A maintainer report showed the cost of that: every
  helper update, forever, needed the legacy `NOPASSWD: /usr/bin/python3`
  grant (real root) added by hand and removed again. `update` (helper
  v6) keeps the invariant in a stronger, still-safe form instead of
  reopening it: a candidate is installed only when `ssh-keygen -Y
  verify` accepts a signature from the **Jen project's own release
  key** — the identical permanent ed25519 trust root §3.1's self-updater
  already uses, embedded in the helper byte-for-byte (a test diffs the
  two copies) — under a namespace distinct from the release-tarball's
  own (`jen-kea-helper`, never `jen-release`, so one signature can never
  be replayed as the other), **and** the candidate declares a strictly
  higher `HELPER_VERSION` than the one running (equal counts as
  not-newer; a downgrade is never installed, even signed). A
  fully-compromised Jen can therefore install a genuine, newer Jen
  release's helper, and nothing else — Jen's own SSH identity is never
  the thing being trusted, exactly as before. The op never touches
  sudoers and never restarts anything; candidate, signature and an
  optional local `/etc/jen-kea-helper/allowed_signers` (root-owned, not
  group/other-writable, ≤ 8 KiB — an ADDITIVE rotation/test hook, never
  a replacement for the embedded key) are written into a fresh
  `tempfile.mkdtemp()` beside the real binary and removed unconditionally
  when the op returns; the final install is a plain `os.replace()`.
  **Rotation:** add the new key alongside the old one in BOTH
  `RELEASE_SIGNERS` copies (`jen-update-root.py` and `jen-kea-helper`)
  for one release before switching which key `release.yml` signs with —
  the same shape as §3.1's own rotation note, done in the same commit
  so the two never drift (a test enforces the twin). A host below
  helper v6 has no `update` op at all: reaching v6 is a fresh
  install/upgrade over the legacy `sudo python3` path, pressing
  **Update helper** in Settings → Kea → SSH — it re-copies the current
  file, then asks the freshly-copied helper its own version rather than
  trusting what the copy script printed (v5.19.1 fix: it used to trust
  the echo, and separately used to treat any installed version as fully
  current instead of comparing against the version Jen actually wants)
  — or a manual `install -m 0755` by an administrator. That one hop
  still needs the legacy `sudo python3` grant present for that one run,
  same as a fresh install — the last time it is ever needed.
- **The legacy grant can remove itself — never create itself** (v5.49.0).
  Settings → Kea → SSH has **Remove legacy grant**: over that grant, a fixed
  script deletes `/etc/sudoers.d/jen-kea`, refusing unless the helper's own
  sudoers file exists, holds the helper line and passes `visudo -c`, and Jen
  itself refuses unless the helper already answers. It is not a helper op and
  adds no sudoers string; there is deliberately no opposite action, because
  writing `NOPASSWD: /usr/bin/python3` would be Jen handing itself root on
  the Kea host. Granting stays by hand (the page prints the commands).

**A file that is no daemon's own (7.4.3, HOST-003).** `read-config` also answers for a Kea `*.conf` that is no daemon's own (the Control Agent's), under any of its service names; `kea_host.read_conf_file` uses it to fill in a form, with no config revision and no legacy fallback.

**Helper protocol v2 (v5.16.0 — optimistic concurrency).** `read-config`
now also returns `"sha256"`, the hex SHA-256 of the raw config-file
bytes (whitespace and key order included — the point is to detect a hand
edit). `apply-config` accepts an optional `"expect_sha256"`: when
present, the helper takes an exclusive `flock` on a sidecar
`<path>.jen_lock` (never on the config itself — `os.replace` swaps the
inode), re-hashes the live file, and refuses with
`{"ok": false, "error": "conflict", "sha256": <current>}` **before**
running `kea-dhcpX -t` if it doesn't match (`""` means "must not
exist"). Success also returns the SHA of the bytes just written. Every
v2 response — protocol errors included — carries `"helper_version"`, so
Jen learns the real number from any op, not just `version`.
`JEN_HELPER_MIN_VERSION` stays 1: a v1 host keeps working, and
`JEN_HELPER_WANT_VERSION = 2` only drives an "upgrade available" hint.

**Helper protocol v3 (v5.23.0 — D2 support).** `"d2"` joins
`"dhcp4"`/`"dhcp6"` as a valid `service` for `read-config`,
`test-config`, `apply-config`, and `service`, resolving to the
`kea-dhcp-ddns` binary and the `kea-dhcp-ddns-server` /
`isc-kea-dhcp-ddns-server` unit pair. No protocol *shape* changed — a
v2 caller talking to a v3 helper sees identical dhcp4/dhcp6 behavior —
so this is purely an allowlist addition, not folded into
`JEN_HELPER_WANT_VERSION`: D2 is an optional subsystem most installs
never touch, and bumping the general "upgrade available" threshold to 3
would nag every operator instead of just the ones who open the DDNS
page's D2 tabs. `kea_host.d2_supported(server_id)` checks the
per-server recorded version directly, gating the D2 tabs only. A host
still on v1/v2 gets a plain "D2 needs jen-kea-helper v3+" message
instead of a `not-allowed` helper error — and, deliberately, is never
routed through the legacy `sudo python3` fallback for `d2` calls: that
engine's binary/unit-name logic treats "anything that isn't dhcp4" as
dhcp6, so a d2 call reaching it would have silently run `kea-dhcp6`
commands against D2's own config file.

**Helper protocol v4 (v5.29.0 — `install-tls`).** One new op, for the
https half of "Set up direct socket" (Settings → Kea): it writes the TLS
material a daemon's `https` control socket references — exactly three
files, `ca.crt`, `server.crt`, `server.key`, under the **fixed**
directory `/etc/kea/tls/<service>/`. The payload names the service and
carries the three PEM bodies; it never carries a path, so the op's whole
path wall is "these three basenames under this one directory" — the
same shape as the config-file wall, with nothing for a caller to steer.
The directory is created `root:root 0755`; each file is written tmp +
`os.replace`, owned `root:<daemon group>` (the unit's `User=`, else
`_kea`, else root — ISC's own packages run the daemons as root), `0640`
for the key and `0644` for the certificates; a pre-planted symlink at
the root, the service directory, or any target is refused. Content is
guarded only by PEM block markers and a 64 KiB cap: the helper is pure
stdlib and cannot parse PEM, so Jen validates the material it generated
(`jen/services/kea_tls.py`, with `cryptography`) before sending it, and
the helper only makes sure it's writing a PEM-shaped file and not, say,
a shell script into a root-owned directory. Ordering is what makes the
op safe to use: `install-tls` runs **before** `apply-config`, and the
apply carries the three paths as `tls_paths`, so a half-done push is
caught as `tlsmissing` by the config test rather than as a daemon that
won't start. Like D2, this is gated per host by
`kea_host.tls_supported(server_id)` (recorded version ≥ 4), not by
`JEN_HELPER_WANT_VERSION` — only the https path needs it — and a v1–v3
helper's `unknown-op` reply becomes a plain "needs helper v4" message.
There is deliberately **no legacy fallback** for this op: key material
never rides a generated root script.

**Helper protocol v7 (v5.66.0-beta.2, Q104 — hardening the signed
update, no protocol shape change).** A third-party review of v6's design
found three gaps in the machinery AROUND `update`, none in what it
verifies:
- **No PATH trust.** Every binary the helper runs (`kea-dhcp4/6`,
  `kea-dhcp-ddns`, `systemctl`, `apt-get`, `ssh-keygen`) is resolved
  through `_find_bin()`, a root-owned walk over a fixed `_BIN_DIRS` list
  (`/usr/sbin`, `/usr/bin`, `/sbin`, `/bin`, `/usr/local/sbin`,
  `/usr/local/bin`, in that order) requiring each candidate be a regular
  file, root-owned, and not group/other-writable — never `shutil.which()`,
  never a bare name handed to `subprocess.run`. The helper's own shebang
  is `#!/usr/bin/python3 -I` (isolated mode), and every subprocess it
  spawns gets a fixed, minimal environment rather than the one it
  inherited. This was already safe on every real target (Ubuntu's
  `secure_path` covers it), but a root privilege boundary shouldn't
  depend on the caller's sudoers configuration staying that way.
- **`HELPER_BUILD`.** A helper-only change (like the PATH hardening
  itself) doesn't bump `HELPER_VERSION` — the protocol didn't change —
  so `op_update`'s old `new_version <= HELPER_VERSION` check would call
  such a file `not-newer` forever. `HELPER_BUILD` is a separate integer,
  bumped on every change to the file regardless of `HELPER_VERSION`;
  `update` now requires the candidate's build to be strictly higher when
  the version is equal (a protocol downgrade is still never installed,
  even with a higher build). `tests/kea_helper_build.json` pins
  `{"build": N, "sha256": <hash of jen-kea-helper>}` — a test fails
  unless a file change is paired with a build bump, the same discipline
  the `RELEASE_SIGNERS` twin test already enforces for the signing key.
- **Preflight and rollback.** A signed, strictly-newer candidate could
  still fail to run at all on this particular host (a syntax error, a
  Python-version incompatibility, a host-specific import failure) —
  `update` used to write and `os.replace` it with no check beyond "the
  signature verifies". It now runs the candidate's own `version` op in a
  throwaway process first (`/usr/bin/python3 -I <candidate> version`,
  fsynced, a 10 s timeout, the fixed environment) and requires it to
  answer `ok: true` with the exact version/build it declared; only then
  does it copy the CURRENT helper aside to `<path>.prev`, install the new
  one, and repeat the same check against the installed path — a failure
  there restores `.prev` and reports `postflight-failed` instead of
  leaving a broken helper live.

**Helper build 8 (v5.66.0-beta.4, Q106 — a build-only change; `HELPER_VERSION`
stays 7).** The one gap the rollback above still had: it only ran `if
prev_saved`, and `prev_saved` was only set when `_SELF_PATH` was already a
regular file — so on the rare host where it wasn't (no helper installed
yet, or something else occupying the path), a postflight failure on that
first `update` had no `.prev` to restore, and the new, broken bytes stayed
installed anyway. `update` replaces an installed helper, it never installs
one: `op_update` now refuses BEFORE writing or preflighting any candidate
bytes with `not-installed` whenever `_SELF_PATH` is not a plain regular
file, which makes the `.prev` copy — and therefore the rollback — always
happen from here on. A rollback that itself fails (`os.replace` raising —
disk full, permissions changed mid-flight) is reported as `rollback-failed`
naming both `_SELF_PATH` and `.prev`, rather than the misleading
`postflight-failed` (which implies the old helper is back); this is the
one signed-update failure that is a genuine incident needing hands on the
host. `tests/kea_helper_build.json` re-pinned to build 8.

**Helper build 10 (v5.68.0-beta.6, Q141 — a build-only change; `HELPER_VERSION` stays 7): the two-tier trust rule.** Build 7's `_find_bin()` required
every binary the helper runs to be `root:root`, and that was applied to the Kea daemon binary too. ISC's own packages do not ship it that way: a Kea 3.0.4
ISC deb installs `/usr/sbin/kea-dhcp4` as `_kea:_kea` 0750 (and ISC's container image owns it by its service account the same way), so every op that
validates a config (`_run_kea_test`, shared by `test-config` and `apply-config`) answered `missingbinary` for an installed Kea, from build 7 until this
build. The test fixture had been altered to fit the check (the system suite's Kea node chowned the binary to `root:root` under a comment asserting that real
packages do the same, never verified against the packages Jen targets); the lesson is that an altered fixture is a claim about production and is checked
against a real target before the check ships. The rule is now explicit about WHO executes the file:
- a binary the helper runs **as root** — `systemctl`, `apt-get`, `ssh-keygen`, and a `kea-dhcpX` that is `root:root` — must be `root:root` with no group/other
  write bit, exactly as before;
- the Kea **daemon** binary otherwise is run **as the account the daemon runs as** — `subprocess.run(..., user=, group=, extra_groups=[])`, the unit's `User=`
  (the same `systemctl show` lookup `_daemon_group` uses), else the binary's own owner — and is trusted only when it is a regular file owned by exactly that
  account, a system account (uid below 1000, never root), with no group/other write bit;
- anything else is `missingbinary` with the reason in `detail`, which `kea_host` carries to the Servers page line and the Health row.
Running `-t` as the daemon's own account is what the daemon does on every start, so a compromised `_kea`-owned binary gains nothing it did not already have, and
root never executes a file an unprivileged account can replace. The temp file `-t` reads is written 0644 explicitly and `_CLEAN_ENV` gains `HOME=/`. The ops list
above is unchanged; `tests/kea_helper_build.json` is re-pinned to build 10 and kea-compat records the binary's owner and run-as user per ISC image so the
suite goes red the day ISC changes it.

**Helper build 11 (v5.68.0-beta.13, Q148 — a build-only change; `HELPER_VERSION` stays 7): the validation run's credentials and its file.** The temp copy
`<conf>.jen_tmp` that `-t` reads is the whole Kea config, database credentials included, and was written 0644 so the daemon's account could read it; that
made another local account's reach depend on `/etc/kea`'s mode on whichever package was installed. It is now created with `os.open(..., 0o600)` (a stale
file of that name is truncated and re-moded, and a symlink is not followed) and `fchown`/`fchmod`ed on the descriptor — **owned by the
account that runs `-t`** (the daemon's own account when the binary is run as that account, root's own when it is `root:root` and run as root), **mode 0600**
either way — and removed on every exit path as before, so the minimum the validator needs is all that exists. The validation identity is also now the unit's
own: `_unit_account` reads `User`, `Group` and `SupplementaryGroups` in one `systemctl show -p User -p Group -p SupplementaryGroups`, the gid is the unit's
`Group=` when set (else the passwd primary), `extra_groups` are the supplementary gids (`grp.getgrnam`, or a numeric gid), and a group the host lacks
is `missingbinary` WITH the reason, never a guess. A unit with a group (TLS material readable through it) used to start under systemd and fail Jen's `-t`.
The ops list is unchanged and so is the sudoers line; `tests/kea_helper_build.json` is re-pinned to build 11 and kea-compat records `/etc/kea`'s owner and
mode per ISC image so the exposure window this closed is on record.

**Helper build 14 (v5.68.0-beta.16, Q151 — `HELPER_VERSION` stays 7): one identity, ownership that cannot silently fail, the set commit.** The promises build 13 made, kept by every
path. **One resolver:** `_daemon_group` (the unit's `User=` -> that account's passwd primary group, else `_kea`, else root) is deleted and `op_install_tls` takes `server.key`'s
group from `_unit_account` (the effective gid after `Group=`, numeric `User=` accepted; no non-root account -> root:root; an unresolvable user/group is `unit-account` with the
reason, never a guess) - the same identity validation runs as; before, a unit with `Group=kea-config` got a key its daemon could not read. A source test (S4) refuses a second
`systemctl show -p User`. **New-file ownership:** a brand-new config is `root:<effective daemon gid>` 0640 for a non-root account, `root:root` 0600 for a root daemon - never 0644
(it carries `lease-database.password`). **No swallowed ownership failure:** `_finish_private` lets `fchown` raise (the temp is removed, the live file untouched), `_chown` (the
swallowing wrapper) is gone, `install-tls`'s directory `chown`s and `op_update`'s are plain `os.chown`, and the one case a directory fsync legitimately cannot work
(EINVAL/ENOTSUP/EBADF) is named by errno in `_fsync_dir` - `op_update` treats any other fsync failure as a failed install and rolls back; S4 refuses `except OSError: pass` /
`suppress(OSError)` around `chown`/`fchown`/`replace`/`fsync` in the file. **The set commit:** `_commit_file_set([(path, data, uid, gid, mode)])` stages every member privately,
reads every live member into memory WITHOUT moving it, replaces each in order, and on any failure puts every replaced member back byte-for-byte (a member that did not exist is
removed) and reports `write-failed` naming every path that could not be restored; `install-tls` uses it, and `jen/services/certs.py::commit_file_set` is the same shape for the
Jen host (§3.1: the HTTPS upload, the Kea CA's `commit_rotation`, `ensure_ca`, `issue_client_cert`). The ops list and the sudoers line are unchanged.

**Helper build 13 (v5.68.0-beta.15, Q150 — `HELPER_VERSION` stays 7; one new op): private from the first byte, the lock on every op.** Sweep D found
three writers that created a fixed-name file with the process umask and fixed its mode afterward: `op_apply_config` wrote `<conf>.jen_apply_tmp` (the whole
candidate config, database passwords included) with `open(tmp, "w")` and copied the destination's mode on after the fact, `op_install_tls` wrote `server.key`
0644 and `chmod`ed 0640 once the private key was on disk, and `shutil.copy2` made the `.jen_backup` copy the same way; the two deterministic temp names
(`.jen_tmp`, `.jen_apply_tmp`) were also shared by any two helper processes on one config, and the `.jen_lock` flock was taken only `if expect is not None`
(so `test-config` never locked and Author Config's applies never locked). **`_private_tempfile(directory, prefix)` is now the one way a file is created**:
a unique `.name.<16 hex>.jen_tmp` in the target's own directory, `O_CREAT|O_EXCL|O_NOFOLLOW`, 0600 from the first byte; `_install_private` writes and fsyncs it,
applies the FINAL owner/group/mode to the DESCRIPTOR (`fchown`, `fchmod` - never to a path another process could swap) and `os.replace`s it. A replacement of a
0600 config is never readable by another uid at any instant; the new-file mode (0644) and the key's final 0640 are reached only once the file is complete.
**The validation copy** is `root:<the daemon's effective gid>` 0640 - readable by the account that runs `-t` through its group, not writable by it (build 11
made the copy that account's own, so it could change the config between the write and the check) - and a root-run check keeps a root 0600 copy. **The lock**
(`_locked(path)`, an `flock` on `<path>.jen_lock`) is taken for EVERY `test-config`, `apply-config`, `remove-config` and `install-tls` (on the service's TLS directory),
and held for the whole op; `expect_sha256` stays the optional comparison it is. **The execute bit**: `_daemon_bin_ok` requires `S_IXUSR` (`os.access(X_OK)` is root's
answer - true when ANY class may execute - so a `_kea`-owned file with `o+x` and no `u+x` passed and then failed to exec as `_kea`); a root-run `root:root` binary needs
its owner bit; one run as the unit's account needs the group/other bit it will actually use (`_group_may_exec`). **`remove-config`** (the op list was then version, read-config,
test-config, apply-config, remove-config, service, tail-log, install-package, install-tls, update; build 15 adds investigation-arm, investigation-disarm and
investigation-status, build 16 investigation-timer, build 19 config-write-check, allow-config-write and deny-config-write (build 20 binds their `service` to the name of Kea's own file where the file names one: `kea-dhcp4.conf` is `dhcp4`, a custom name names no service; build 21 makes the basename and state-file walls full matches, so a trailing newline is refused; build 22 adds `config-loaded`: `read-config`'s answer plus the file's size and mtime, the host's `now` and the daemon's own `status-get` (`pid`, `uptime`, `reload`) read on its control socket - the one clock the proof in §3.17 is made from; build 23 (Q282) makes `config-loaded` ask the control socket of the SERVICE's own section - `Dhcp6` for a kea-dhcp6.conf, which build 22 read as `daemon: null` because it looked for `Dhcp4` alone - and read a credential file as the account of THAT service's unit; `service` was already validated, no op and no path was added; build 24 (Q283) makes the investigation ops and `--self-restore` take `dhcp6` beside `dhcp4`, each daemon with its own record in the same state directory under the one timer - no op, no unit and no path was added; build 28 (Q291) makes `config-loaded` answer `ctime`, `file_ns` and `started_ns` (when the file last changed in any way, exact, and when the daemon that answered wrote its pid file, before it opened its configuration; CFG-004, CFG-017), changes what `install-package` runs, below, and names the commit of a restore's own reload in the record and in the answers of `investigation-disarm` and `investigation-status`) - see "The Kea host owns the restore of investigation logging" below and "Jen 7.0: a per-server choice of path" at the end of this section): removes a config file only if it still hashes to exactly the
required `expect_sha256` (a 64-hex value, never "" - there is no removing "whatever is there"), under the same lock; it is the rollback of an Author Kea Config target that had
no file (§3.11). The sudoers line is unchanged. `tests/test_kea_helper.py` proves it with a directory watcher that stats every entry in a tight loop while the real op runs
120 times under umask 022, plus two concurrent test-configs that each validate their own candidate, a test-config that waits for an apply, and the lock taken on every op.

**Helper build 12 (v5.68.0-beta.14, Q149 — a build-only change; `HELPER_VERSION` stays 7): identity first, trust second.** Build 11 consulted
`_unit_account` only after `_bin_owner_ok` had already decided a `root:root` binary was fine, and then returned "run as root": a root-owned binary under a
unit with `User=_kea` was validated by root, so the check could pass on a certificate, key or directory the daemon (running as `_kea`) cannot read - the same
class of mismatch Q141/Q148 had just closed for the other ownership. `_find_kea` now resolves the unit's identity FIRST (`User=` by name or numeric uid via
`pwd.getpwuid`, `Group=`, `SupplementaryGroups=`; `extra_groups` = `os.getgrouplist(name, gid)` ∪ the unit's, deduplicated, primary left out), verifies the
binary SECOND (`root:root` with no group/other write bit - which the unit's account must also be able to execute, via the other-execute bit or its group - or
owned by exactly the unit's system account), and runs `-t` as the unit's identity whenever the unit names one. **What runs as root, and when:** `-t` runs as
root only when the unit names no user, or root, and the binary is `root:root`; everything else drops to the unit's account, `setgroups` included. A user or
group the unit names that the host does not resolve is `missingbinary` WITH the reason, never a fall-through to root. With no unit user (a bare container),
the pre-5.68 rule is unchanged: the file's own system-account owner, or root for a `root:root` file. The ops list and the sudoers line are unchanged;
`tests/kea_helper_build.json` is re-pinned to build 12, and kea-compat records, per ISC image, who the daemon runs as beside who the helper would run the check as.

- `jen-config` mutation now happens **in Jen** (`jen/services/kea_config_edit.py`,
  pure functions) rather than inside a generated script. Read → mutate →
  apply is not a single atomic step on the Kea host, but since v5.16.0
  the write is guarded: the v2 helper enforces `expect_sha256` under the
  lock above, and a v1 / legacy host gets a best-effort compare in Jen
  (re-read, canonical-JSON diff against the last recorded revision,
  refuse on mismatch) with a one-per-request "no atomic guard" warning.
  Every config Jen writes — and every out-of-band change it notices on
  the next read — is also recorded in `kea_config_revisions` (jen_db,
  migration 20, extended by migration 21) as a diffable, restorable
  revision; see the admin guide.
- **The v1/legacy compare now runs BEFORE the write, not after
  (v5.28.0).** Through v5.27.x, `read_config_versioned()` returned
  `sha=None` for a v1/legacy host, so every caller's `expect_sha256`
  guard was silently a no-op — and on the rare caller that *did* wire
  up its own compare, the check ran against the helper's response
  **after** `apply-config` had already overwritten the file. Every
  caller now goes through one `_jen_side_conflict()` guard that runs
  first: it re-reads the live config and compares
  `"canonical:" + sha256(canonical(cfg))` — a sentinel standing in for
  "no raw sha available" — against the same sentinel computed when the
  config was first read for this request. A mismatch refuses the write
  with `code="conflict"` before anything is sent to the helper; the
  sentinel itself is stripped back to `None` before the real
  `apply-config` payload goes out, so a v2 helper never mistakes it for
  a raw-sha comparison. **v5.28.1** — a v1/legacy `apply_config()`
  success now also returns this same sentinel as `result["sha256"]`
  (computed from the config just written) instead of nothing at all, so
  a caller that stores "the sha we just wrote" to guard a *later*
  operation — `kea_changeset`'s revert, below — is never left guarding
  it with `None`.

**A hash always says what it hashes (v5.20.0 — `hash_kind`).**
`kea_config_revisions.sha256` has always held one of two genuinely
different quantities with no way to tell them apart: the helper's
raw-bytes hash (v2) or `sha256(canonical(cfg))`, a Jen-computed
stand-in (v1 / legacy) — and a v1→v2 upgrade meant the two got compared
against each other, always mismatching, so `config_history_restore`
always conflicted until a fresh Jen write happened to replace the
stored value. Migration 21 adds `hash_kind ∈ {raw, canonical, legacy}`
(`legacy` marking a pre-5.20.0 row of unknown kind); `record()` now
requires it as a keyword on every call. The first contact with a
server/service, and the first read after a `canonical` host's helper
crosses to v2, is recorded as a `baseline` revision rather than
`external` — a crossover is not a hand edit, it's Jen re-establishing
what it can trust to compare against. `config_history_restore` only
passes `expect_sha256` when the latest revision's kind is `raw`;
otherwise it reads the live hash immediately before applying, since a
`canonical`/`legacy` value was never comparable to the helper's raw
hash to begin with.

**The legacy-grant check runs at check time, not just install time
(v5.20.0).** `kea_host.check_helper()` — the one place Jen already
talks to a Kea host to ask its helper version — now also probes whether
`/etc/sudoers.d/jen-kea` (below) is still present and records that
alongside the version, so Health Center can warn about it without
adding an SSH round trip of its own (Health Center's own rule is no SSH
at render time). This closes a gap where a host could have both the
current helper **and** the old root grant, and nothing would say so.

**The legacy fallback.** A host that does not have the helper yet falls
back to the pre-5.11.0 path: Jen generates a Python script, base64s it,
pipes it over SSH into `sudo python3`, and runs it as root. That
requires the old `NOPASSWD: /usr/bin/python3` grant — which **is root,
full stop**: a compromised `www-data` on the Jen host is root on every
such Kea box. Jen shows an admin banner naming every server still on
this path, and flashes a warning on each use. **Success is now read
from the remote command's real exit status (v5.28.0), not sniffed from
stdout text** — `paramiko`'s `recv_exit_status()` is read after stdout/
stderr, since it blocks until the channel closes; before this, e.g.
`service_action`'s legacy path ran `systemctl restart ... || systemctl
restart ...; echo done` and treated the unconditional trailing token as
proof of success even when both attempts had failed. The fallback is
kept for compatibility and **is not removed anywhere in the 5.x line** —
removing it would break a clean upgrade for anyone still relying on it,
which is the MAJOR trigger. `CLAUDE.md` rule 9 still applies: any new
Kea-side capability is a new helper op **and** a documented change to
both sudoers subsections in `docs/admin-guide.md` and
`docs/troubleshooting.md`.

The Jen side of this same "www-data writes a root-run file" problem was
fixed in v5.2.6 (§3.1, §6); v5.11.0 closes the Kea side for hosts that
have adopted the helper.

**Investigation logging rides on the helper that is already there (v5.68.0-beta.3, Q138).** Turning a Kea
server's `kea-dhcp4` logger up to DEBUG for a bounded time adds NO helper op and NO sudo string: the
change is `kea_changeset.apply_change` (`apply-config` with the sha guard, `kea-dhcp4 -t` preflight,
revert on failure, an audit row and a config revision), the daemon learns of it through `config-reload` on
the control channel Jen already uses (restart through the existing `service` op only when the daemon answered and lacks
or refuses it - v5.68.0-beta.21, Q156: `_reload_support` is yes / no / unknown, and "unknown" (the API did not answer) REFUSES turning logging on, because a restart of a
production daemon must not follow from a Control Agent that was down - and (v5.68.0-beta.22, Q157) the SECOND call is judged the same way: `_daemon_step(..., allow_restart=False)`
for `turn_on`, so a `config-reload` that does not return 0 (a refusal, a connection failure, a timeout: one reply shape) puts the file back through `_revert_file` and restarts nothing; turn-off and the expiry restore still fall back to the restart, and say why), and the log is read through `tail-log`. The only thing the helper sees is a config whose
`kea-dhcp4` logger entry carries a `user-context` marker saying what to restore; `docs/admin-guide.md`
names the one logger entry Jen touches. **A marker that has lost its `restore` object is never read as "these keys never existed"
(v5.68.0-beta.13, Q148).** `kea_config_edit.clear_investigation_logging` validates the marker before it mutates anything: `restore` must be
`{"created": true}` or carry BOTH `severity` and `debuglevel`, each the literal `"absent"` or a real value. Anything else - a hand edit, a partial
write - returns `marker-invalid` with the logger and the marker left exactly as they were (it used to read as `{}`, so every key was "absent" and
the logger's severity and debuglevel were removed together with the marker). The change set aborts before any write, the index entry is KEPT and
flagged, the sweep records it as the entry's error every minute, the Health row goes red naming the server with the by-hand text, and *Turn it
off now* says the same; turning it on again over a damaged marker is refused too, since recording the current DEBUG values as "what to restore"
would make DEBUG the thing to put back. **A damaged marker is judged when it is seen, not when it is due (v5.68.0-beta.14, Q149).** Beta.13 validated
the marker only after its deadline check, so a damaged marker with a future `until` answered `nochange`, and the full scan adopted a live marker without reading
its `restore` - Jen knew logging was on and did not know it had lost the way back until the deadline. `kea_config_edit.validate_investigation_marker(cfg)` is now a
separate question (can the way back be trusted - a marker that is not even an object counts as damaged), asked first by `clear_investigation_logging`, by
`set_investigation_logging` and by every full scan: the entry is marked `damaged` on the scan that reads it (Health red at once, audit row once, the DEBUG left
exactly as it is, Turn on refused). The guidance no longer points at the damaged object: `by_hand_damaged` sends the operator to Servers → Config history, to the
revision recorded just before the oldest consecutive "investigation logging on" one (linked when the server is still in Jen), then to restore the logger from
that config or a backup, delete the `jen-investigation` user-context, validate, reload or restart, and press **Forget** - which Jen accepts for such an entry only
after reading the config and finding no marker in it.

**The Kea host owns the restore of investigation logging (v5.68.0-beta.29, Q165, helper build 15).** Nine betas put the logger back FROM JEN, so each guarantee was a statement
about Jen being alive, its database readable, its config pointing at the right Kea and its record intact - and each review found the sequence in which one of those was not.
Now the host holds the promise. Three ops, one argv mode, one pair of systemd units, and **no sudoers change** (the timer runs the helper as root with no sudo involved; the one
`/usr/local/sbin/jen-kea-helper` grant and the banner-warned legacy grant are exactly as they were).
- **`investigation-arm {service, path, until, restore, jen}`** validates `service` (`"dhcp4"`; from build 24 `"dhcp6"` as well, see "Build 24" below), the config path (the same rule as every op), `until` (an aware ISO time at most 24 h
  ahead) and `restore` (exactly `{"created": true}` or exactly `{"severity", "debuglevel"}`, each a real value or the literal `"absent"`), and under the config's lock writes
  `/var/lib/jen-kea-helper/investigation-dhcp4.json` (root 0700 directory, root 0600 file, `_install_private`: private from its first byte; kea-dhcp6's is `investigation-dhcp6.json` beside it). It then makes sure
  `jen-kea-investigation.service` (`Type=oneshot`, `ExecStart=/usr/local/sbin/jen-kea-helper --self-restore`) and `jen-kea-investigation.timer` (`OnBootSec=30s`,
  `OnUnitActiveSec=60s`, `Persistent=true`) exist, `daemon-reload`s when it wrote them, and `enable --now`s the timer. The reply carries `timer`: `"systemd"` only when
  `systemctl` accepted the timer and reports it active, else `"none"` with the reason (a container, no systemd). **A host that reports `"none"` is refused**: Jen reverts the
  file and nothing is turned on.
- **`investigation-disarm {service, path}`** runs the restore routine NOW (the very routine the timer runs); the state file is kept with `restored_at` and `how` for
  `investigation-status`. **`investigation-status {service}`** returns the state file (or `armed: false`). From build 28 (Q291) both answer `commit` for a restored record whose reload this
  helper made and proved by the daemon's own `config-get`: `{"pid", "uptime", "reload", "now", "stat": {"name", "time"}}` (`_commit_of_the_reload`). In this order, right after that proof: one
  `status-get` (`now` is the host's clock read before it); one `statistic-get` of `subnet[N].total-addresses` (`total-nas` for kea-dhcp6; N is the lowest subnet id of the file), which Kea's
  `commit()` sets again every time, so its own time names the commit in microseconds; the completion lines in Kea's log since before the signal, which must be exactly one; and one more
  `config-get`, whose loggers must be the file's. Kea writes the completion line before it commits, so a commit the statistic can show has its line already; it writes it through the loggers of
  the configuration that is coming, which is why all of them are compared. It says which commit of the daemon that reload was, so Jen records the reload and no commit another program made
  (`kea_api_config.note_the_reload`, CFG-017). Where the log cannot be read or could have lost a line, where the level hides the line (above INFO) or the output is not flushed, where it has a second configuration or one of Kea's
  subnet commands, where the statistic did not come or the file has no subnet, `commit` has the four numbers and `"author": false`, and no `stat`: the daemon has read this file, and whose its
  last commit is nobody can say. Jen then records that the daemon has loaded the file (CFG-004) and never the commit. There is no such key after a restart, after evidence from the log or the
  process, where no signal was sent, and where the numbers did not come; Jen then records nothing. The reload that turns logging on is Jen's own `config-reload` over the API, where no log can be read: Jen asks one
  `status-get` after it and treats it as `"author": false` always (`reload_made_now`). An older Jen reads none of it.
- **The restore routine** reads the config, puts the `kea-dhcp4` logger back from the STATE's `restore` object (not from the marker - a marker someone deleted, or damaged, changes
  nothing), validates the result with `-t` as the daemon, writes it privately (the previous file kept as `.jen_backup`), then sends the unit's main process **SIGHUP** and waits
  a few seconds for the unit to stay `active`; when it does not, or has no process to signal, **one restart per state file, never more** (from build 25 a daemon that is NOT RUNNING
  is left stopped instead: "Build 25" below). A failure is written to the state's
  `last_error` and retried on the next tick. The logger transformation is `_restore_logger`, a port of `kea_config_edit.clear_investigation_logging`, held identical by ONE
  vector file (`tests/vectors/investigation_restore.json`) that both implementations are tested against; unlike Jen's it does not need the marker (it restores a logger that has
  the marker OR still sits at DEBUG 55, and leaves a logger somebody changed on purpose since alone).
- **SIGHUP** reloads the logger on every Kea Jen supports: `tests/kea_compat/test_log_levels.py::test_sighup_reloads_the_logger` writes the DEBUG config, sends the daemon SIGHUP and
  reads `config-get` with the pid unchanged, then the same for the restore - on 3.0.3, 3.2.0 and 3.3.1 (the record is in that run's `log-levels-<version>.json`, key `sighup`).
- **`jen-kea-helper --self-restore [--now]`** (argv, no JSON on stdin) is what the timer and boot run: for every state file whose `until` has passed (every one with `--now`)
  and whose `restored_at` is empty, the restore routine. A state file that is not one `investigation-arm` could have written is reported and never acted on.
  `op_update` is unchanged; a host updated to build 15 gets the units the first time logging is turned on.

**Build 16 (v5.68.0-beta.30, Q167) makes the promise provable.** (1) *A restore is done when Kea's own log says so.* `_reload_daemon` notes the size of Kea's log (the path the arm
recorded: the `kea-dhcp4` logger's file output, else `[kea] dhcp4_log_path`; the arm refuses a path that does not exist), sends SIGHUP and reads what Kea wrote past that offset
(`_await_reload`): `DHCP4_DYNAMIC_RECONFIGURATION_SUCCESS` is completion; at a restored level that hides that INFO line, `DHCP4_DYNAMIC_RECONFIGURATION` (written by the old logger, always
visible) followed by `_STARTED_SETTLE_S` of no failure id counts; a failure id (`DHCP4_DYNAMIC_RECONFIGURATION_FAIL`, `DHCP4_CONFIG_LOAD_FAIL`) is reported with Kea's line and is NOT followed by a
restart (the file is the problem); silence earns the one restart, checked by `_await_restart` (unit active, no start-failure id). The ids are those recorded on Kea 3.0.3, 3.2.0 and 3.3.1 by
`tests/kea_compat/test_log_levels.py::test_sighup_reload_log_lines`, which asserts the helper's constants against them. `restored_at` is written in exactly one place, behind a verified `how`
(INV-007); a failed tick counts in `attempts` and ten set `needs_hand`. (2) *The host's record is authoritative* (INV-008): `investigation-arm` over an unresolved record is idempotent (same
path, restore and deadline), an extension (same restore, later deadline, `extended_from`), or refused with `error: "armed"` and the record; an unreadable state file blocks an arm too. (3)
`investigation-status` reports `timer_active` / `timer_enabled` (and `last_error: "Restoration timer is not active"` for an armed state without one); `investigation-timer {action: "ensure"}` re-asserts
the units and the timer. (4) `--self-restore` exits 1 on a failed restore. A state armed by build 15 carries no log path and is verified the way build 15 did, once. (Found by the system stack at build 16: the legacy install script traveled as ONE command argument, and Linux caps an argument at 128 KiB, so "Install helper" failed with `Argument list too long` once the helper passed ~96 KB; `_legacy_python3` now sends the base64 script on stdin - the same pipeline, so the legacy grant is unchanged.)

**Build 18 (v5.69.0-beta.1, Q170) puts walls round what the helper does as root.** A config in a daemon-owned `/etc/kea` is the daemon account's to write, so everything the helper
derives from one is bounded. (1) *Credentials and sockets*: `_http_credentials` reads a credential file only when `directory` is `/etc/kea` itself (`_CRED_ROOT`): that directory is opened by descriptor
(`O_DIRECTORY|O_NOFOLLOW`) and the bare file name is opened relative to it, `O_NOFOLLOW|O_NONBLOCK`, regular with exactly one link, at most 4 KiB, owned by root or the daemon's account and
writable by neither group nor everyone, first line only (no path is resolved twice, so nothing the daemon's account can rename in between is followed); `_control_socket` takes a unix
socket only under `/run/kea`, `/var/run/kea` or `/tmp` by realpath. Neither is ever derived from a config `-t` has not passed in this process: the restore's "nothing" branch (nothing written)
runs `-t` on the file as read before `_reload_daemon` can ask it for anything, and the arm does the same before it looks for an evidence channel. (2) *Symlinks*: `_open_conf` opens
every config reader (`read-config`, `apply-config`, `remove-config`, the restore, the arm, the state record) `O_RDONLY|O_NOFOLLOW|O_NOCTTY` and checks `S_ISREG` on the descriptor;
`tail-log` and the log cursor do the same; `install-tls` opens `/etc/kea`, `tls` and `tls/<service>` by descriptor (`openat`, `mkdirat`) and `_commit_file_set(dir_fd=...)` writes through
the last one, so a link swapped in at any moment is refused or never reached. `tls_paths` are `[path, kind]` pairs under `/etc/kea/tls` by realpath and anything else is `tlsmissing`
without a look. (3) *Locks*: `_locked` keeps `<state dir>/locks/<sha256(path)[:16]>.lock` (root 0700, out of the daemon's reach) and, for this one build, the old `<path>.jen_lock` too (so a
build-17 helper mid-operation and a build-18 helper never run concurrently; build 19 drops it); the restore's form is bounded (`LOCK_NB` polled to `_LOCK_WAIT_S` of the clock, then
`_LockBusy` is a failed tick) and the unit has `TimeoutStartSec=120`, so one hung holder cannot silence the timer (INV-001's 120 s). (4) *The one restart is recorded first*: `_save_state`
fsyncs the directory, and a budget that cannot be recorded refuses the restart (INV-012); an unreadable state directory is a failed tick, never "nothing armed" (INV-013); `_state_usable`
validates completion metadata and a completed build-15/16 record is `legacy-unverified` (INV-014); the credential and socket walls are INV-015. (5) *Identity never falls back to root on a
guess*: a failed `systemctl show` and "no unit of either name while `_kea` or `kea` exists" are refusals, and the replacement of a config anyone could read is `root:<daemon group>` 0640.
The ops list and the sudoers line are unchanged.

**Build 17 (v5.68.0-beta.31, Q168) asks the daemon.** A log line is not the daemon: beta.30 treated a reload-START line as completion and could record a restore the daemon had not made. The evidence is now
the running daemon's own answer, found through `_control_socket(config)` (a unix socket, or an http one on a local address, from the FILE the helper wrote) and asked by `_ask_daemon`
(`config-get`): `_daemon_matches` compares the logger the daemon reports with the logger the FILE has (the file is the target - not the restore object). Three evidences are accepted and recorded in
`state["evidence"]`: `config-get`; `log` (`DHCP4_DYNAMIC_RECONFIGURATION_SUCCESS`, read by `_LogCursor` incrementally and following the file's identity across rotation, used only when no socket
answered; an exhausted or unreadable log is unconfirmed, never success); `process` (after the one restart: `_await_restart` requires a NEW active main pid and no start-failure id). `restored_at` is written in
`_restore_state` and nowhere else, after `how` and `evidence`; `_restore_state` re-reads the record under the lock, so a record someone else restored is "already restored" (no signal, no restart). There is no
legacy branch: a record armed by build 15 or 16 is verified by this contract (it gets `log_path` and `verified_by_build` at its first tick). `_read_state` is the one loader and has three answers (a record, none, bad):
arm, disarm, status and `--self-restore` all use it, and a state file that exists and cannot be read is never "no session" (`bad-state`; INV-009). The arm needs no `log_path` but refuses `no-evidence` when
neither a socket nor a readable log could ever prove the restore. A daemon that has answered once during a verification is judged only by its answer: a completion line in the log or a fresh process counts only for a daemon that never answered, every wait is bounded by the wall clock (`_monotonic`, `_SOCKET_WAIT_S` 2 s), and the one restart is recorded on disk before it is issued. The ops list and the sudoers line are unchanged. Jen's side: `_investigation_op` turns `bad-state` into a code, `_host_phase` treats it as an unreadable
host conflict (Health fails, turn-on refused) and `INVESTIGATION_MIN_HELPER_BUILD` is 17. The walk (`tests/test_investigation_model.py`) adds the evidence channel and invariant I11: a host record marked
restored is about a daemon that is not at DEBUG 55.

**Build 24 (v7.4.0-beta.4, Q283) restores kea-dhcp6 too.** The four investigation entries (`investigation-arm`, `investigation-disarm`, `investigation-status` and `--self-restore [--now]`) take
`service: "dhcp6"` beside `"dhcp4"`; any other value is `not-allowed` as before. No op was added (the table still has eighteen), no sudoers byte, no unit and no path outside
`/var/lib/jen-kea-helper/`: the record of kea-dhcp6 is `investigation-dhcp6.json` beside `investigation-dhcp4.json` (`_STATE_FILE_RE` is a full match of exactly those two names), and the ONE timer
`jen-kea-investigation.timer`, whose two unit texts are byte for byte build 23's, restores every record whose own deadline has passed. A record is read, judged, restored and written under the lock of ITS
file, so arming one daemon never shortens, lengthens or rewrites the session of the next, a record that cannot be read is `bad-state` for its own service while the next one is restored, and a record whose
`service` is not the one its file name says is `bad-state` too. Everything the restore used to say with a `kea-dhcp4` literal is now read from the service in three tables (`_INV_SECTIONS`,
`_INV_LOGGERS`, `_INV_IDS`): the section (`Dhcp6`), the root logger (`kea-dhcp6`: at DEBUG 55 it governs every sub-logger, as kea-dhcp4's does), the daemon's own control socket (`_control_socket(config,
service=)`, the walls of INV-015 unchanged), the unit (`_resolve_unit`: `isc-kea-dhcp6-server`, else `kea-dhcp6-server`) and Kea's log ids, which are kea-dhcp4's with the prefix `DHCP6_`
(each read from the log of a real kea-dhcp6 3.0.5, 3.2.1 and 3.3.4 that was made to reload, to refuse a reload and to fail a start): completion `DHCP6_DYNAMIC_RECONFIGURATION_SUCCESS`, the reload-START line `DHCP6_DYNAMIC_RECONFIGURATION` (never evidence), a
refused reload `DHCP6_DYNAMIC_RECONFIGURATION_FAIL` and `DHCP6_CONFIG_LOAD_FAIL`, a failed start `DHCP6_CONFIG_LOAD_FAIL`, `DHCP6_INIT_FAIL` and `DHCP6_SERVER_FAILED` (in the binary, as
kea-dhcp4's is). The evidence for `restored_at` is the same three, each about THAT daemon: its own `config-get` on its own socket showing the logger its FILE has, its own completion id when no socket
answered, or a NEW active process of its own unit after the one restart. `_restore_logger` is one transformation for both, held to Jen's by the same vector file, where every kea-dhcp4 case has a
kea-dhcp6 twin and four cases hold one daemon's restore off the logger of the next. **One restore of build 23 changed, for both daemons, because it could never succeed:** Kea refuses a file whose
`loggers` is an EMPTY list (`kea-dhcp4 -t` and `kea-dhcp6 -t` exit 1 with a syntax error on 3.0.5, 3.2.1 and 3.3.4), and that is what removing the one entry Jen had created left behind in a file that had no
`loggers` key before the session - so the helper's own `-t` refused the restored file on every tick (`testerror`) and DEBUG 55 outlived its deadline. The restore now removes the list with its one entry
(two of the twelve vector cases of build 23 changed their `after`; a list that still holds an entry stays). An HTTP control socket that names no `socket-address` is asked on
`::1` for kea-dhcp6 (where it listens, measured on the three versions) and on `127.0.0.1` for kea-dhcp4: build 23's `config-loaded` asked `127.0.0.1` for both, and with both daemons on port 8000 answered a kea-dhcp6 file with kea-dhcp4's own pid and clock (measured on all three). For kea-dhcp4 nothing else is
decided differently: the build-23 test files run unchanged against build 24 apart from the build number, the two tests that said a kea-dhcp6 record was not a record and the vector cases above, and
a comparison of the two builds drove 158 kea-dhcp4 scenarios (1185 steps) through both with the same replies, exit codes, records, files, signals and `systemctl` calls. One tick restores the due records
one after the next. Proved against real daemons on 3.0.5, 3.2.1 and 3.3.4, the real timer included (the helper installed and run as root in a booted container of each version, with nothing of the helper stood in and the daemon's own control socket as the witness); the registry entry is INV-018.

**Build 25 (v7.4.0-beta.4, Q284) keeps the tick's promise to one daemon whatever the trouble of the next, and never starts a daemon somebody stopped.** No op was added (eighteen), no sudoers byte, no file. The pass on Q283 held kea-dhcp4's config lock, froze kea-dhcp4 with SIGSTOP, hung its `-t` and broke its record, each on the real timer, and kea-dhcp6 was still at DEBUG 55 at its deadline + 120 s in every one (INV-001's bound), and the reverse. Four changes to `_self_restore` and `_restore_state`: (1) *a guard per record* (`_tick_guarded`): an exception out of a record is that record's failure, in the tick's `failed` list and in the record's `last_error` as `helper-exception: ...`, and the loop goes on; (2) *most overdue first* (`_overdue_first`: open sessions by deadline, then resolved ones, whose re-verification is a look); (3) *the slow steps last*: on the first pass a record is worked impatiently, so a config lock is tried without waiting and the one restart is not issued (`_Later`); when every record has had its turn the tick comes back, waits for a lock at most `_TICK_LOCK_WAIT_S` (20 s; `investigation-disarm` keeps `_LOCK_WAIT_S`, 60 s) and issues the restart, and a record that was not yet due when the tick began is looked at once more after a slow step. A record alone in the tick is worked patiently at once, so a kea-dhcp4-only host sees build 24's sequence; (4) *bounded steps*: the restore's `-t` has `_KEA_TEST_TIMEOUT_S` (30 s) and its `systemctl restart` `_RESTART_TIMEOUT_S` (60 s); a timeout is a failed attempt (the restart budget stays spent, systemd finishes the job, and the next tick asks the daemon it finds). `test-config`, `apply-config` and the arm call `-t` as before. What one daemon's trouble can still cost the next is the first pass's own bounded waits: the signal's `_HUP_WAIT_S` (8 s) and the socket questions inside it. The unit keeps `TimeoutStartSec=120`; a tick systemd ends is safe at every step (the budget is on disk before the restart) and the next one goes on. The timer unit gains `AccuracySec=1s` (systemd's default of a minute let ticks fall 60 to 120 s apart: measured), rewritten with one `daemon-reload` by the next `investigation-arm` or `investigation-timer`.

**A daemon that is not running is left stopped (build 25, decision M3 of Q284).** `_not_running`: the unit has no main pid, systemd calls it `inactive` or `failed`, and no process whose command name is the daemon's binary exists on the host (`_daemon_pids`, a read of `/proc/<pid>/comm`; a `/proc` that cannot be listed is "could not look", never "no process"). Then the file is restored and validated as always and `restored_at` is written with `how: "nothing"` and the fourth evidence, `not-running`, with `unit_state` beside it; nothing is signaled, the restart budget is not spent and nothing is started, for the tick and for `investigation-disarm` alike. `_completion_ok` and `_state_usable` accept the two only together. Any other state of the unit (`activating`, `deactivating`, a main pid with any word) and a process of the daemon outside its unit take build 24's path. Up to build 24 the routine issued its one restart here and so STARTED a DHCP server its operator had stopped (reader H of the pass on Q283, H4). The evidence is still the remote system's own answer: systemd's about the unit and the kernel's about the processes, asked at that moment; a daemon started later reads the restored file, and the re-verification (build 19) still looks for fifteen minutes. A build-24 helper put back by hand over such a record calls it `bad-state` (it knows no `how: nothing`): the update op refuses a downgrade, so this takes a copy by hand. Known and not changed: the restore reads the file with `json.loads`, so a comment added by hand during a session fails the restore until it is removed (H6; the helper has no comment-tolerant reader). The registry entries are INV-007 (the evidence), INV-027 (the tick) and INV-028 (not started).

**Build 26 (v7.4.0-beta.4, Q285) never issues a verb that starts a unit.** No op was added (eighteen), no sudoers byte, no file. The pass on Q284 started a stopped daemon three ways through build 25: a process of the binary outside the unit made `_not_running` answer "cannot say" and the routine went on to `systemctl restart` (two DHCP servers on one host); a daemon stopped while the routine waited for its SIGHUP was restarted because `_not_running` was asked once, before the wait; and a masked unit was "no Kea unit" for ever. The restore's one restart is now `systemctl try-restart` (a source test refuses `restart` and `start` for the whole file's `systemctl` calls), `_not_running` is asked again immediately before it and before the restart budget is written, a unit `_resolve_unit` cannot find with `_daemon_pids() == []` is `not-running`, and a unit that is down where `_not_running` cannot say so ends unresolved with nothing started. `_restore_locked` takes `due_only` (the tick, never a person's `--now` or disarm) and raises `_NotDue` when the record read under the config lock is no longer due; `_tick_guarded` writes an exception onto the record as it is on disk; `_run_bin` bounds every `systemctl` call (`_SYSTEMCTL_TIMEOUT_S`, 15 s) and returns exit 124 with empty output, which every reader of a unit's state takes as "unknown". Jen's own half in build 26 was `investigation_logging._unit_stopped` (replaced by `_restore_restart` and `_unit_question`: build 27, below): the `service` op's `status` is asked before each restart Jen issues for a restore (`_daemon_step`, `_restore_core`), an `inactive` or `failed` answer ends the step with `left_stopped`, and "did not answer" is not "stopped". The walk's I23 holds Jen to it without exemption (`tests/_investigation_world.py::_started_by`), with the mutation `test_i23_is_red_when_jen_restarts_without_asking_the_units_state`.

Jen's side is display and audit: `turn_on` refuses below build 17 (`kea_host.INVESTIGATION_MIN_HELPER_BUILD`, "press Update helper"), writes the file through the change set, **arms the
host after the write and before the daemon is asked**, and on a failed arm or a `"none"` timer reverts the file and refuses; `turn_off` and the sweep's restore call
`investigation-disarm` (Jen's older file-writing path is the fallback when the host cannot); the sweep reads `investigation-status` for every live entry and shows the host's
`last_error`. A hand step for an armed entry is one command on the host: `sudo jen-kea-helper --self-restore --now`.

**Build 28 (Q291, 7.4.4) adds no op and no path: it changes `install-package`.** Builds up to 27 ran `apt-get install -y kea-<dhcp4|dhcp6|dhcp-ddns>-server`, the distribution's name, on every host and read apt's exit code; beside ISC's packages apt 3 (Ubuntu 26.04) answers that by removing `isc-kea-common` and the daemons that depend on it, and exits 0 (apt 2, on 22.04 and 24.04, gives up). Build 28 asks dpkg which Kea packages are installed (`_kea_packages_installed`: `dpkg-query -W` in a fixed format, installed = `ok installed`, the twin of `kea_authoring.dpkg_installed`, both held by `tests/vectors/q291_u_dpkg_status.json`), answers `already-installed` and runs nothing for a daemon that is there, picks the package of the family the host runs at exactly the version of its common package (`_install_plan`; the distribution's unpinned name where no Kea is installed; `unreadable` for both families at once; `refused` where the distribution's Kea is installed and ISC's package of the daemon asked for is `config-files`, the host a build up to 27 left behind: the distribution's package would take over ISC's file and delete it at its purge), refuses while dpkg has unfinished work (one of the eight names in any state but installed, `config-files` or absent, or a `Conf` line of the dry run with no `Inst` line, or apt's own "not fully installed or removed" count: apt would finish it, and a Kea package's configure step restarts its daemon), runs `apt-get update` and a dry run (`apt-get -s install -y -o quiet=0 -o APT::Output-Version=0 -o APT::Get::AutomaticRemove=false <target>`, WITHOUT `--no-remove`: with it apt 3 names no package; the options win over the host's own apt settings, which could hide the lines that are read) whose plan `_apt_plan` reads from apt's own `Inst`/`Remv` lines and summary line (the recorded texts of the three releases are `tests/vectors/q291_u_apt/`), refuses when the plan removes anything or changes an installed package, and only then runs `apt-get install -y --no-remove -o APT::Get::AutomaticRemove=false -o Dpkg::Options::=--refuse-confnew -o Dpkg::Options::=--force-confold <target>` (with that setting on, apt refuses every `--no-remove`); "installed" is said after dpkg and the daemon's file both say so. The reply keeps `ok` and `output` and adds `result` (`installed`, `already-installed`, `refused`, `unreadable`, `failed`, `broken`), `detail`, `family`, `package`, `version`, `would_remove`, `would_change`, `also_installed`, `unit`, `unit_state`, `processes_changed`. Jen's side (`kea_host.install_package`): look for the daemon's file as the SSH user first (`kea_daemon_presence`: there, missing or unknown, never a guess), never send the op to a helper below `INSTALL_PACKAGE_MIN_HELPER_BUILD` (28), read only `result` (an `ok` with no `result` is "not known"), and on a host without the helper run the SHIPPED helper's own text once through the legacy `sudo python3` grant (`_legacy_install_script`), so both paths give one verdict; the `sudo apt-get install` string left `kea_host.py`. `tests/test_q291_u_install_package.py` holds all of it, with a whole-tree test that every package-changing apt argument list in host-run Python carries `--no-remove` or is a dry run.

**Restarts are paced (Q269, BR1).** systemd refuses a start of a unit beyond `StartLimitBurst` (5) inside `StartLimitIntervalSec` (10 s: its own defaults, and what ISC's `isc-kea-dhcp4-server` runs with) and leaves it `failed` until a person starts it. File mode applies every change by a restart, and from 7.3.0-beta.4 a reservation in Kea's configuration file is such a change: reader K reproduced six saves in ten seconds on 3.3.4 through Jen, and the rollback restart was refused too (the reproduction by the pass on 7.3.0-beta.4 on 3.2.1: restarts 1 to 4 rc 0, 5 and 6 rc 1 `failed`, and `reset-failed` plus `start` brings it back). The decision was that no helper build is needed: `kea_host.service_action` is the one place a restart is sent, keeps the times of the restarts it sent by server and daemon, and sends at most `RESTART_BURST` (4) inside `RESTART_WINDOW` (11 s, the unit's ten seconds and one more because systemd counts a start when it happens). A fifth waits for the oldest to leave the window, and is never refused, since the caller may be a rollback; the answer carries `waited`, and `kea_changeset._restart` turns it into a line. One start of the five is left to systemd's own `Restart=on-failure`. It does not see starts Jen did not send. The property, held by a fake clock at six paces: no five restarts are ever sent inside ten seconds. Proven on real systemd: not by the unit suite (the system tests' lease-file stack has no systemd and says so in its docstring); see the notes of the release.

**Build 27 (v7.4.0-beta.5, Q286) makes Jen's own restart a `try-restart`.** No op was added (eighteen), no sudoers byte, no file. The `service` op's actions are now `restart`, `try-restart`, `enable`, `disable` and `status`; the four that change the unit wait up to 60 s, the questions 15 s. `status` and `try-restart` answer `outside_unit: true` for a unit that does not run while a process of the daemon does (by command name, or named by its pid file). In Jen, `investigation_logging._restore_restart` is the one place a restore restarts anything: it asks the unit's state, sends `try-restart` only for `active` or `reloading`, and on every other answer restarts nothing and keeps the entry (`not_restarted`, and `outside_unit`); the restart is never part of the write's change set, so a failed one does not write DEBUG back. `kea_host.service_action` sends a helper before build 27 `restart` only after asking the state, and the legacy path sends `systemctl try-restart`. The walk's I23 has no exception for a restore, whether or not the host answers the question; a restart that is part of a change a person asked for (turning logging on, another configuration change) is that person's act and is not judged by it.

**A restart is a success only when the unit stayed active (TXN-005, Q270; BS1, BS17, BS18).** `systemctl restart` exits 0 when the unit was STARTED. A configuration `kea-dhcp4 -t` accepts can still be refused by the daemon a moment later (an HTTP control socket on an address the host lacks, a MySQL lease database with no backend hook), and then systemd starts the unit again until its start limit and leaves it `failed`; Jen had said "Kea restarted" and the change set had kept the change. Without a helper build, `kea_host.service_action` now asks the same server's `status` (the helper's existing `service` op) 1, 2 and 3 seconds after the restart returned (`RESTART_HOLD_CHECKS`); the restart is `ok` only when every check says `active`. A check that answers any other state ends the checks and the answer is `{"ok": False, ..., "not_held": True}` with "<unit> did not stay running after the restart (systemd says: <state>)", which the change set treats as any failed restart: every target is put back and restarted. That costs about three seconds on every restart in File mode, which is the price of the answer. A check that could not be asked (a transport fault) leaves the restart `ok` and says `hold_unknown`, and the change set then adds one warning line, "Jen could not ask whether Kea stayed running after the restart". A host on the legacy path (no helper) gets NO check: the legacy grant the admin guide documents names `systemctl restart` and no status command, so a status there is refused by sudo, and a refusal read as "not active" would roll back every good change on such a host. A restart the legacy path sent is returned as it was; a status the helper could not give (refused, answered by the legacy fallback, or with no state in it) is `hold_unknown`, never a failure. The legacy status command itself stays `systemctl status`, never `is-active`. A restart that did not hold has used systemd's start limit by itself, so `service_action` fills the pacing record of that server and daemon with `RESTART_BURST` entries stamped when the failed check was read: the rollback's restart waits about eleven seconds and starts the old configuration. A restarted Jen keeps no count, and the unit's limit is the host's, so an EMPTY record is read as holding `RESTART_BURST` starts made when this process began (`_process_started`): a restart in the first eleven seconds of a Jen process waits for that window to pass, and one after it does not wait. Every route that calls `service_action(..., "restart")` outside the change set (Restart Kea on the Servers page, a Config history restore, the Windows import, TLS rotation) shows the same waited sentence (`kea_host.waited_sentence`, one function shared with `kea_changeset._restart`). What is not covered: a start Jen did not send (a person's, a second Jen's) can use the limit up, and Jen cannot see it; only a helper `reset-failed` would clear a unit that is already `failed`, and that is a helper build.

**Jen 7.0: a per-server choice of path (Q212, 7.0.0-beta.1).** Everything above this paragraph is the FILE path, and it stays: a server's `config_transport` is `api`, `file` or `off`, chosen per server on its card, and an ABSENT key reads as exactly what 5.x did (`file` where the server has an SSH host, `off` where it has none) - no existing server gains a write path or changes its path on upgrade. On the `api` path a change is `config-test`, `config-set`, `config-write` and a verify against the daemon's own `config-get`, in one module (`jen/services/kea_api_config.py`) that is the only place those commands are sent, guarded by the daemon's digest (compare `config-hash-get` with the digest the change was built from, then set - Kea has no compare-and-set, and inside the two round trips a second client's `config-set` is overwritten without a trace: one Jen instance per daemon is the supported configuration, and the daemon's digest is never called a guard it is not). A change set (§3.11) takes each target over ITS path: file targets are written first (not yet live), api targets second (live at once), the restart ranges over the file targets only, and a target changed over the API is put back over the API. dhcp4 was the only service served over the API in 7.0.0-beta.1; since 7.4.0-beta.3 (Q282) kea-dhcp6 is served over the API by the SAME path, by parameter (`SERVICE_KEY` holds `dhcp4` and `dhcp6`): the hash guard, the nine steps of `apply`, the file proof, the pending record, the readiness check and its consents are the engine's own for either daemon, and nothing is written twice. D2 stays on the file path (no row proves `config-set` with TSIG keys). **Each daemon has its own write mode (Q282, T1).** kea-dhcp6's is the per-server key `config_transport6` (`api`, or absent), beside `config_transport` in `[kea]` and `[kea_server_N]`: `kea_api_config.declared_transport(server, "dhcp6")` is `off` where the server's own `config_transport` is `off` (Read-only covers both daemons), `api` where `config_transport6` is exactly `api`, and else what kea-dhcp6 has always had - `file` with an SSH host, `off` without. So a server whose kea-dhcp4 is on Live API keeps kea-dhcp6 on the file path until a superadmin switches kea-dhcp6 too (nothing changes on upgrade), and a kea-dhcp6 file write onto such a server is not compared with a daemon it is not on (`kea_host.apply_config` asks `declared_transport(server, service)`). **Each daemon has its own readiness check (Q282, T3):** kea-dhcp4's stored result stays `config_transport_probe:<id>` (nothing rewritten), kea-dhcp6's is `config_transport_probe:<id>:dhcp6`, built in ONE place (`kea_api_config.probe_key`); its consents, its remembered refusal and its pending change are its own, and its record is bound to the address kea-dhcp6 is asked at, `ssh_host`, `ssh_user` and kea-dhcp6's own file (`_bound(server, "dhcp6")`), so a re-pointed kea-dhcp6 closes kea-dhcp6's gate alone. The Write mode card (§3.17) gains a second block, headed with the server and `kea-dhcp6`, only while IPv6 is on and the server has a kea-dhcp6 address; the switch, the check, the settlement and the two grants take a `service` field (`dhcp4` when absent; `dhcp6` is a 404 while IPv6 is off). **The six layers of this contract (Q154, Q282):** live - the daemon's own `config-get` proves each change (`tests/test_q282_transport6.py::TestApplyInOrder`, for both daemons); persisted - `config-write`'s file, kea-dhcp6's `kea` revisions and the `config_transport6` key (`TestTheSwitchOfKeaDhcp6`); derived - the card's block, the capabilities' `config_transport6` and `config_gate6`, Health's `kea6_write_gate`, the Doctor's `config-transport6-*` findings (`TestHealthAndTheDoctorSayKeaDhcp6`); delivered - every IPv6 write route's flash and audit row (`tests/test_q282_transport6_routes.py::TestEveryIpv6WriteRouteOverTheApi`); restored - a kea-dhcp6 revision of Config history put back over its API (`TestARestoreOverTheApi`); exported - `servers.json` of the support bundle names kea-dhcp6's mode and facts while IPv6 is on (`TestHealthAndTheDoctorSayKeaDhcp6`). What stays on the helper is what is not a daemon command: log tails and Trace, the investigation timer and the marker's file on the host, TLS material, the direct-socket setup (a change to `control-sockets` is never sent over the socket it changes), a package install and the helper's own update. The helper gains three ops (build 19: `config-write-check`, `allow-config-write`, `deny-config-write`) for ONE fact - whether the daemon's account may write its `-c` file - and its grant is a group and a mode on one regular file (0660, set by descriptor, never the directory, never an `o` bit; §3.17, row 91). Build 22 (Q219) adds a fourth, read-only: `config-loaded` - `read-config` plus the file's mtime, the host's own clock and the daemon's `status-get`, so that "is this file one the daemon has loaded" is answered by one clock on one host (§3.17). The helper's op list is therefore (eighteen since build 22, and still eighteen at build 23 - Q282 adds none): version, read-config, config-loaded, test-config, apply-config, remove-config, config-write-check, allow-config-write, deny-config-write, service, tail-log, install-package, install-tls, update, investigation-arm, investigation-disarm, investigation-status, investigation-timer.

**A session is a daemon's (7.4.0-beta.4, Q283).** kea-dhcp6 has investigation logging with the same parts, each doubled per daemon and none shared: the logger (`kea-dhcp6` in `Dhcp6`), the marker in that daemon's file, the host's record (`investigation-dhcp6.json`, helper build 24; the ONE timer walks every record and judges each by its own deadline), and Jen's entry. Jen's record is two settings since Q284 (INV-024): `investigation_logging` holds kea-dhcp4's sessions under the server id, exactly as stored before, and `investigation_logging6` holds kea-dhcp6's under the server id too; no migration. IN MEMORY the two are one map whose key is made by `investigation_logging._key(server_id, service)` and read by `_parse_key` and by nothing else (`<id>` for kea-dhcp4, the handle `<id>:dhcp6` for kea-dhcp6); that handle is never stored, and a stored entry under it, or under the key of the daemon it does not name, is a damaged record. Inside the service kea-dhcp6 of a server is a view of the server made in one place (`_for_daemon`), so every function that took a server takes a daemon and no call site chooses a file, a section, a logger name or a unit for itself. The rules: one SERVER at a time for the whole of Jen, both daemons of it allowed (`_on_elsewhere`); an operation on one daemon reads and writes nothing of its twin; removal and an identity change of the server are refused while either is on; the opt-in switch gates turning on for both and Jen's IPv6 switch additionally gates turning kea-dhcp6 on and drawing its buttons, and neither gates anything that shows, ends or restores a session; INV-008 holds per daemon (a host record of one daemon is never read as its twin's); INV-016 holds for kea-dhcp6 (the write stays on the file path in both Write modes, `kea_host.investigation_writer(compare=True, service="dhcp6")` asks the compare question of `config_transport6`, and a Read-only server is refused). The recovery scan of an unreadable record looks at kea-dhcp6 where the sweep may act on it: when IPv6 is on in Jen, or when the unreadable text itself names a kea-dhcp6 session. Its limit is stated, not hidden: with IPv6 off in Jen AND the record lost entirely, or for a server with no kea-dhcp6 address, Jen's scan does not find a kea-dhcp6 at DEBUG; the host's timer still puts it back at its deadline (I10), which is the promise. The restore transformation now deletes an emptied `loggers` list for kea-dhcp4 as it did for kea-dhcp6 (`kea-dhcp4 -t` and `kea-dhcp6 -t` of 3.0.5, 3.2.1 and 3.3.4 refuse `"loggers": []`; before this, a session turned on over a kea-dhcp4 file with no `loggers` key could not be put back: the helper's config test and then Jen's own refused the result, and the daemon stayed at DEBUG 55 under its marker until the file was edited by hand; measured with the 7.4.0-beta.3 tree and helper build 23 on real daemons of the three versions). The walk (`tests/test_investigation_model.py`) runs every operation and fault for both daemons and adds I18 (Kea is never handed a file it does not take), I19 (kea-dhcp6 is never turned on with IPv6 off, and every stored session is shown under its own server and daemon), I20 (one server at a time), I21 (an operation on one daemon never changes its twin's file, running configuration or host record) and I22 (a conflict shown for a daemon is one that daemon's own host record reported); `JEN_MODEL_V6_SHARE=0` is the walk as it was before kea-dhcp6.

**The hand-offs, decided (Q214, 7.1.0-beta.4).** Q212 left four things on the file path "until Q214". Each is decided here, from what a compat row or a system scenario shows, and none of them moves. (1) *Investigation logging's own writes stay on the file path.* The Kea host restores the FILE and tells the daemon to re-read it (INV-001), so the marker must be in the file, the host armed and Jen's entry stored BEFORE the daemon runs DEBUG 55: that order is what I1 and I10 rest on. A `config-set` has the daemon at DEBUG 55 first, and `config-write` after it (row 07 shows the file then carries the marker) only repairs the file afterward; between the two a Jen that stops leaves a daemon at DEBUG 55 nobody is armed for. What the file path cost on a server whose transport is `api` is closed instead: turning logging ON reloads the file, and a daemon that runs a change its file lacks (a `config-set` by hand, an apply whose `config-write` did not land) lost that change. Turn-on is now asked the choke point's question (`kea_host.investigation_writer(compare=True)`, `kea_api_config.api_daemon_differs`) and refused before anything is sent (INV-016; the walk's I14; System boundaries test_26). Every write that takes the marker OUT is still never asked: DEBUG 55 must always be able to come off. (Q291, 7.4.4: after that question one more is asked, which can only refuse: does the running daemon have something its file does not hold, `kea_only_running.places`. A page view makes the newest row of Config history out of whatever the daemon runs, and a file that was Jen's own last rendering was not compared at all, so a subnet that another program had set ended with a turn-on. A superadmin may tick a box that names the places and go on: INV-016. The switch to File over SSH asks it too.) (2) *The direct-socket setup, its removal and the socket restore stay on the file path.* A change to `control-sockets` is never sent over the socket it changes, and row 05 shows there is no safe staging beside the file for an unprivileged daemon; no row makes a `config-set` of the daemon's own socket followed by anything a sequence that can be undone when the socket does not come back. (3) *dhcp6 and D2 stay on the file path.* (Decided in 7.1.0-beta.4, and for kea-dhcp6 superseded by Q282 in 7.4.0-beta.3: `SERVICE_KEY` holds `dhcp4` and `dhcp6`, kea-dhcp6 has its own write mode and nothing moves until a superadmin switches it; D2 alone stays on the file path.) ISC's compat images carried `kea-dhcp4` only when this was decided (row 10 was skipped on 3.0.5, 3.2.1 and 3.3.3). (4) *The readiness check sends no `config-write`.* Without SSH whether the daemon may write its file stays "unknown until the first change": a `config-write` is never dry, it replaces the file with Kea's own rendering, so only the switch (with its consents) and a real change send one. The system stack's two Kea nodes keep the file path as their declared transport, because scenarios 02, 03 and 12 are ABOUT that path's restart; the API path has its own scenarios on the same daemons (23, 24, 25 and 26), all four in the subset a `-beta.` tag runs.

**The threat-model paragraph (7.0).** A daemon whose account may write its own `-c` file can persist what it runs - a hook-library path, a logger - which is ISC's intended model for `config-write` and a posture the operator chooses per host on the card, with `deny-config-write` as the way back. Kea writes the file in place, so a crash in the middle of a write is a file the daemon cannot start on; where there is no SSH that is repaired from Config history by hand. Jen accepts both the way §3.3 accepted the SSH push, with the reasons written here: the alternative to the first is a root-owned file the daemon cannot persist to (no change survives a restart without SSH), and to the second a copy-and-rename Kea does not do. `config-get` is not redacted (database passwords in plain text, row 01 of §3.17), so the API transport carries secrets in both directions: its replies are never logged or stored unencrypted, only the encrypted revision body (`config_revisions`) holds a configuration. The investigation marker stays on the file path in 7.0.0-beta.1 (INV-001: the host restores the FILE), a write over the API is refused inside the host's restore window and the host keeps verifying after a restore (helper build 19; build 20: only the marker of the session the record is of - its deadline is the record's `until` - so a NEW session's marker, written before its arm replaces the record, is not put back), and `guard_kea_write` is the one definition of the marker question for both writers (INV-005).

### 3.4 API key scope

Originally API keys were deliberately global-scope (integration
credentials, not restricted-human access). v5.1.11 (migration 13) added
a per-key `subnet_access` column: `api_keys_create` clamps a key's
scope to what the creating user can themselves see (any "all" or
out-of-access subnet in the submitted form is dropped server-side), and
the `/api/v1/*` routes apply the same subnet restriction as the human
UI. A key with `subnet_access = NULL` is still global — that's the
default for a key created by an unrestricted admin, and remains a valid
"this is a trusted integration credential" choice.

**Writes (v5.34.0, Q33).** The API was read-only until then. Write
endpoints exist now for exactly the things that are Jen's own tables or
Kea's host database (reservations via `host_cmds`, device name/owner/
notes, subnet notes) - and, since Q268, a reservation Kea keeps in its
configuration file (one change set of §3.11, which restarts the daemon;
since Q279 for kea-dhcp6 as well, over SSH or - since Q282, where kea-dhcp6 is on Live API - over the API with no restart, and a server with neither is no write target: the answer is a 409 with the sentence the page
shows). Nothing else that edits a Kea configuration file (subnets, pools,
options, classes) is exposed: that needs the changeset engine and a human
preview. Two additional controls: a per-key `can_write` flag
(migration 25), off by default so every pre-existing key stays
read-only; and a per-key rate limit on writes (60 a minute, applied by
`api_key_required(write=True)` itself since v5.65.8, so a plugin's write
endpoint shares the budget of the core ones). An API request has no
Flask-Login user, so every write is audited with the key's name as the
actor. The surface is described by `/api/v1/openapi.json`, generated
from one Python dict; a test walks Flask's URL map and fails when a
`/api/v1/` route and the document disagree.

**IPv6 (Q279, 7.4.0-beta.2).** `/api/v1/subnets6`, `leases6`, `leases6/<duid>`,
`reservations6` (GET, POST) and `reservations6/<key>` (DELETE) are the twins of
what IPv4 has and nothing IPv4 lacks. Every one checks the key first (a bad key
is a 401), then whether IPv6 is on (`kea6.is_ipv6_enabled()`: 404 `IPv6 is off
in Jen.` while it is not, so an IPv4-only install is answered as it was). A
key's list is a list of IPv4 subnet ids, so an IPv6 subnet is reached only
through the IPv4 subnet it is paired with (`access.scope6_for_key`, built on the
one rule `subnet6_visible`: RBAC-007), or by the key's own list of IPv6 subnet ids (Q280); an IPv6 subnet with neither and kea-dhcp6's
global reservations (subnet 0) are for a key with every subnet. A subnet the
key may not see, a reservation of one, and an unknown one are answered alike
(RBAC-002). A read that could not be made is a 503 with the store's own
sentence and a figure that was not read is `null`: the reads are the door's
(KEASTORE-029 to -031, `reservations6(complete=True)`). The page's Add and
Delete of an IPv6 reservation and the REST routes are one function each
(`jen/services/reservations6_ops.py`), so the checks, the Kea commands and the
sentences are the page's. `/api/v1/servers` and `/api/v1/health/kea` carry
`kea6` per server from the cached probe while IPv6 is on (never a probe on the
request) and are byte for byte what they were while it is off.

**Client IP behind a proxy (v5.17.0 / Q6 6D).** Rate limiting, the audit
log and MFA trusted-device records all key off `request.remote_addr`.
When `[server] trusted_proxies` is set (a list of proxy IPs / CIDRs),
`TrustedProxyMiddleware` — installed ahead of Flask, and only when that
list is non-empty — rewrites `REMOTE_ADDR` from the rightmost
non-trusted `X-Forwarded-For` hop and `wsgi.url_scheme` from
`X-Forwarded-Proto`, but *only* when the immediate peer is itself in the
trusted list. An untrusted peer's forwarding headers are ignored
entirely. With the setting on, the Secure cookie flag and HSTS turn on
(the proxy is required to serve HTTPS) and gunicorn gets the same list
as `--forwarded-allow-ips`.

### 3.5 Floor-pinned (not exact-pinned) Python dependencies

Runtime dependencies are declared once, in `requirements.txt` at the
repo root (v5.4.1 — before that the same list was duplicated across
`install.sh`, `Dockerfile`, and `.github/workflows/tests.yml`, which had
already drifted). `install.sh`, the Docker build, and both CI jobs all
`pip install -r requirements.txt`; `requirements-dev.txt` adds the
test/lint tooling. `tests/test_dependency_consistency.py` fails CI if
any of those files re-introduces an inline package pin.

Each pin is a floor (`flask>=3.1.3`) rather than an exact version
(`flask==3.1.3`). This is deliberate: fresh installs automatically pick
up security patches without a maintainer re-reviewing and re-pinning
every dependency on every release. A full lockfile was considered and
rejected for this project's size and solo-maintenance model — it would
mean a deliberate re-lock for every security update, which won't happen
reliably, so stale-by-neglect deps would be the real outcome.

**The tradeoff:** installs aren't fully reproducible — two installs done
weeks apart could resolve to different exact versions — and there's no
protection against a hypothetically-compromised *newest* release of a
dependency (only exact-pinning + manual review addresses that).
`pip-audit` in CI (see below) is the compensating control: it checks
whatever actually gets installed against known CVEs on every push, so a
newly-disclosed vulnerability in a floor-pinned dependency gets caught
even without a version bump.

Both upgrade paths pass `--upgrade` to pip: the in-app updater
(`jen-update-root.py::install_python_dependencies`) always did, and
`sudo ./install.sh` does since v7.1.0-beta.6. From 5.8.0 until then the
by-hand path ran `pip install -r requirements.txt` alone, which leaves an
installed version where it is while it satisfies its floor, so a box that
was only upgraded by hand kept the versions of its first install and only
a raised floor ever moved one. When the upgrade cannot run (no route to
the package index) `install.sh` falls back to the plain install and warns.

v5.5.0 — the self-updater started running `pip`. v5.8.0 moved that into
a `/opt/jen/venv` and made the update transactional — see §6.

### 3.6 MFA secret encryption at rest (v5.4.0)

`mfa_methods.secret` (the TOTP shared secret) is encrypted with Fernet
before storage — see `jen/services/crypto.py`. Backup codes,
trusted-device tokens, and API keys are one-way sha256 hashes because
Jen only ever needs to *check* them; a TOTP secret has to be recovered
in cleartext every 30 seconds to recompute the current code, so it's
encryption with an external key, not a hash.

**The key** lives at `/etc/jen/mfa_key` (0600), created on first use
with the same load-or-create + `$JEN_ROOT` fallback pattern as the
Flask session key (`_load_secret_key()`). It is deliberately **not** in
the database it protects and **not** in database exports.

**Why this is the boundary:** the threat is read access to the `jen_db`
`mfa_methods` table without corresponding access to the application
host's filesystem — a downloaded export, a read replica, a compromised
DB account, SQL injection, a shared DB host. An attacker who already
has `/etc/jen` has the app itself and this buys nothing; that's an
accepted non-goal, same framing as the sudoers grant in 3.1.

**What this means for future changes:** `verify_totp()` fails **closed**
on a decrypt failure (unreadable row skipped, never trusted) — a DB
restored/migrated without its key leaves users on backup codes / an
admin reset, never bypassed. Migration 17 does the one-time in-place
encryption of pre-existing plaintext rows and aborts startup (rather
than minting an ephemeral key) if the key can't be persisted. Any new
code path that reads `mfa_methods.secret` must go through
`crypto.decrypt_secret()` and must not treat a `SecretDecryptError` as
"authenticated".

**Passkeys (v5.31.0)** sit beside TOTP as a second factor
(`jen/services/passkeys.py`, py_webauthn) and need none of this:
`webauthn_credentials` holds the credential id, the *public* key, a
signature counter and a name — nothing that verifies anything on its
own. The trust boundary is different and lives in the ceremony, not at
rest: the relying-party id and origin are derived from the request Jen
is serving (`request.host` minus port; `request.host_url`, which the
trusted-proxy middleware has already corrected), pinned into a
single-use session state with a 5-minute expiry when the challenge is
issued, and verified against on the response — the browser's own
`clientDataJSON.origin` is checked against what Jen expected, never
trusted alone. The state is popped before verification, so a failed
attempt cannot be replayed. A non-advancing signature counter (when
either side's is non-zero) is treated as a cloned authenticator and
refused. The consequence operators must know: a passkey is bound to
the hostname users type, so renaming or re-addressing Jen invalidates
every enrolled passkey. Passwordless login is deliberately not offered;
the password stays the first factor.

### 3.7 The plugin registry's trust root, and checksum-verified installs (v5.21.1)

`plugins/registry.json` — the list Settings → Plugins shows and
installs from — is fetched from
`raw.githubusercontent.com/ltkojak/jen-kea/main/plugins/registry.json`:
this repository's own `main` branch. That's a mutable ref, not a
pinned commit or tag, but it carries no more trust than the app itself
already requires — anyone who could tamper with it could just as
easily tamper with a Jen release the same way they'd tamper with any
other software supply chain rooted in this repo. `fetch_registry()`
(`jen/services/plugins.py`) trusts every field in it as-is; nothing
about the registry itself is independently re-verified.

**What IS independently verified is each plugin's package.**
`install_plugin()` downloads `<download_url>/plugin.zip` and refuses
outright — no exceptions — if the registry entry has no `sha256` or if
the downloaded bytes don't match it, the same fail-closed rule
`jen-update-root.py` applies to Jen's own release tarball.
`download_url` is pinned to a
release **tag** in the plugin's own repository (`.../raw/vX.Y.Z`), not
`main` — a tag doesn't move, so the checksum computed against it at
release time stays valid forever, where a checksum computed against a
moving branch would go stale the next time that branch's tip changed.
This closes the actual gap a compromised plugin repository (or a
compromised registry.json pointing at one) would otherwise exploit: a
plugin's `manifest.json` runs arbitrary `db_migrations` and its
`plugin.py` is imported and executed as `www-data` on install, so an
unverified zip is remote code execution, not just a bad file.

**v5.21.1 removed the one thing that used to be "live" here.**
`fetch_registry()` briefly (v5.3.x) live-fetched each plugin's own
`manifest.json` from `main` to overlay version/description/
db_migrations, so a release didn't need a second manual commit here to
stay accurate. That's gone: once `download_url` is pinned to a tag,
live-fetching from `main` could report a version and migration list
that doesn't match what `install_plugin()` actually downloads and
checksums from the tag. `plugins/registry.json`'s own fields are the
source of truth again, updated by hand in the same commit that pins a
new tag and its checksum — see `plugins/README.md` for the release
checklist.

**The bundled copy is the same code the registry pins (v5.28.2).** The
trees under `plugins/` are what a fresh install sees before it ever
fetches the registry, and what CI's real-manifest migration tests run
against both MariaDB and MySQL 8 — and they had drifted from the
plugin repos for a year in both directions (bundled IPAM a year old;
bundled Network Discovery carrying a scan-breaking bug the repo had
fixed). They're now resynced from the tagged releases the registry
pins, and `tests/test_plugin_registry.py::TestBundledCopiesMatchRegistry`
fails CI if a registry entry and its bundled manifest ever disagree on
version, `requires_jen`, `db_migrations`, or nav. Each plugin repo's
own CI (`tools/verify.py`) enforces the other half: the published
`plugin.zip` is a byte-for-byte rebuild of the tagged tree.

**Plugin migrations are plain SQL, so idempotency comes from the
runner, not the dialect (v5.28.2).** The only way to write a
re-runnable `ALTER TABLE` in plain SQL was MariaDB's `IF [NOT] EXISTS`,
which MySQL 8 lacks — so a plugin was either MariaDB-only (IPAM was,
silently, since its v1.3.0) or non-idempotent. `run_plugin_migrations()`
now records a migration whose only error is duplicate column (1060),
duplicate key name (1061), or can't-DROP-doesn't-exist (1091) as
already applied and continues; these three mean exactly "the schema
is already where this migration puts it," and nothing else (a syntax
error, an unknown table or column) is caught. Together with the
tracking table this gives a plain `ALTER` the same safety `CREATE
TABLE IF NOT EXISTS` always had, on both databases.

The registry record and its `sha256` share the same GitHub trust root
as §3.9's release signing — the checksum binds the downloaded package
to what `registry.json` says it should be, not to an authority
independent of this repository.

### 3.8 Content-Security-Policy: nonce-based script-src, `style-src` keeps `'unsafe-inline'` (v5.22.0)

Through v5.21.x, `Content-Security-Policy` allowed `'unsafe-inline'` for
both `script-src` and `style-src` — templates carried ~148 inline
`on*=` handlers and ~23 literal `<script>` blocks, so a strict
script-src wasn't reachable without touching most of the frontend.
v5.22.0 does that work for scripts: `jen/services/csp.py::nonce()`
generates one unguessable value per request (`g.csp_nonce`, exposed to
templates as `csp_nonce`); every `<script>` tag carries
`nonce="{{ csp_nonce }}"`, and every inline handler was converted to
either base.html's `data-confirm`/`data-href`/`data-submit` delegated
dispatcher or a named function bound with `addEventListener` (delegated
wherever the element lives inside an htmx-swapped partial, since a
direct binding wouldn't survive the swap). `script-src` is now `'self'
'nonce-<value>'` — no `'unsafe-inline'` — and `htmx.config.allowEval =
false` closes the eval-based escape hatch htmx otherwise keeps open for
`hx-on` and `js:` expressions Jen doesn't use.

`img-src 'self' data:` (v5.31.1) is the one directive that widens
beyond `'self'`, and only for images: the TOTP enrollment QR and
uploaded avatars are `data:` URLs, and without an `img-src` of its own
they fell through to `default-src 'self'`, which does not include the
`data:` scheme — the QR was a broken image from v4.4.5 (when the
header arrived) until this. A `data:` image cannot execute anything
under this policy; scripts, styles, frames and objects are unaffected.

`style-src` keeps `'unsafe-inline'` deliberately. Templates carry over
1,200 inline `style=""` attributes; hardening that would mean rewriting
the presentation layer into stylesheets, not converting a fixed,
enumerable set of event handlers — a redesign, not a hardening pass.
The risk this leaves open is narrower than an unrestricted style-src
might suggest: CSS injection can exfiltrate data via `background:
url(...)` selectors or deface the page, but (unlike script-src)
Chrome/Firefox/Safari don't execute arbitrary code through `style=`
content, and every user-controlled string rendered into HTML in this
app already goes through Jinja's autoescaping — an attacker would need
a separate HTML-injection bug first, at which point script-src's own
removal of `'unsafe-inline'` is the more consequential guard.

The rollout shipped in two steps within the same release: step 1 added
the nonce infrastructure and handler conversion but sent the
nonce-based policy only as `Content-Security-Policy-Report-Only`,
alongside the still-permissive enforcing header — any conversion gap
would show up as a browser-console violation report without breaking
anything live. Step 2 (after confirming CI and a review pass found
nothing) promoted the nonce-based policy to the enforcing header and
dropped Report-Only. `tests/test_csp.py` guards the invariant going
forward: every `<script>` has a nonce, no htmx-swapped partial contains
one at all, no inline `on*=` attribute remains (checked repo-wide, with
a staleness-checked allowlist for the one non-live occurrence in
`branding.py`'s SVG-upload rejection regex), no `javascript:` href, and
the header itself carries a fresh nonce per request that matches what
the page actually renders.

**Bundled plugin templates got the same conversion; a registry-installed
copy did not.** (Written when those two were the only bundled plugins; every
directory under `plugins/` is a bundled copy now — `shipped_plugin_ids()` — and
seven ship today.) `plugins/ipam/` and `plugins/network-discovery/` in
this repo are Jen's own bundled copies, converted in this release like
every other template. The plugin *registry* (§3.7) installs from each
plugin's own separately-versioned external repository
(`jen-plugin-ipam`, `jen-plugin-network-discovery`), pinned to a tag
that predates this work — installing or updating via Settings → Plugins
still pulls the older, unconverted templates until those repositories
ship their own nonce/handler fix and the registry entries are re-pinned
to a new tag in a later release. Until then, a registry-installed
instance of either plugin will have inline handlers that a strict
script-src blocks — buttons that did nothing, not a crash — see the
CHANGELOG.

### 3.9 Signed release manifests (v5.26.0)

Through v5.25.x, `jen-update-root.py` verified a release by checksum
alone: it refused to install a tarball whose SHA-256 didn't match the
`SHA256SUMS` asset GitHub published alongside it (§3.5's neighbor —
`verify_release_checksum()`). That's real protection against a
corrupted or truncated download, but not against a forged one — anyone
who could publish an arbitrary `SHA256SUMS`/tarball pair to this
repository's releases (a compromised PAT, a hijacked Actions run) could
get every Jen instance's auto-updater to install it, since nothing
tied the checksum file back to a human decision to cut a release.

From v5.26.0, `release.yml` also signs `SHA256SUMS` with `ssh-keygen -Y
sign`, publishing `SHA256SUMS.sig` alongside it, using an ed25519 key
whose private half exists **only** as the `RELEASE_SIGNING_KEY` GitHub
Actions secret — it has never been written to disk on this repository's
maintainer's own machine, nor checked into history. `verify_release_signature()`
(`jen-update-root.py`) checks that signature with `ssh-keygen -Y
verify` against `RELEASE_SIGNERS`, the public half embedded as a module
constant — the permanent trust root every deployed Jen instance carries
regardless of what GitHub's API returns on a given request. No new
dependency: `openssh-client` (and therefore `ssh-keygen`) is already a
baseline assumption for every target OS this project supports, the
same as the SSH-based config push in §3.3.

**Fail closed, from the release that introduces it.** v5.26.0 is both
the first release whose updater code knows how to verify a signature
*and* the first release that ships one — there is no "signing becomes
mandatory two releases from now" transition window. A missing
`SHA256SUMS.sig` asset is refused exactly like a missing `SHA256SUMS`
already was: `jen-update-root.py` aborts before even downloading the
(large) tarball, not merely before installing it.

**Key rotation.** `RELEASE_SIGNERS` is a single "allowed signers" line
today (`release@jen ssh-ed25519 <base64>`) but the format allows more
than one line — rotating the signing key means adding the new public
key as a second line for one release before the `RELEASE_SIGNING_KEY`
secret is switched to the new private key, then removing the old line
one release after that, so there's always at least one release where
both the old and new key verify.

**What this does and doesn't protect against.** The signing key is a
GitHub Actions secret, so the trust root is "this repository's Actions
environment", not an offline key: it defeats anyone who can replace
release assets or `SHA256SUMS` WITHOUT that secret (a leaked PAT, a
hijacked asset upload) and does not defeat a compromise of the
workflow/signing environment itself (a malicious `release.yml` change
on `main` followed by a tag, or GitHub's own Actions infrastructure).
Independent/offline signing, HSM-backed keys, GitHub Environment
approval on the release job, and separately signed plugin manifests are
roadmap, not shipped.

### 3.10 Root-owned plugin installs (v5.27.0)

§3.7 covers what's verified about a plugin package — a tag-pinned
`download_url` and a checksum that must match. Through v5.26.x that
verification still ran as `www-data`, and the verified files still
landed in a directory `www-data` owns: `/var/lib/jen/plugins/<id>`,
the same tree `discover_plugins()` imports `plugin.py` from and runs as
part of the running process. A `www-data` process that could get a
malicious file into that directory by any *other* means — a bug
elsewhere, a dependency vulnerability, anything short of a full root
compromise — could plant a `plugin.py` that Jen itself would load and
execute on the next restart, surviving that restart indefinitely. This
was an accepted-for-now gap recorded in earlier drafts of §6.1: bundled
plugins were already root-owned and read-only; registry-installed ones
were not.

v5.27.0 closes it with the same request/execute split §3.1 already
uses for Jen's own updates. `install_plugin()` / `uninstall_plugin()`
(`jen/services/plugins.py`) no longer download, verify, extract, or
delete anything themselves on a real systemd host (Docker and dev
checkouts have no unit to trigger and keep the pre-5.27.0 in-process
behavior, unchanged). Instead:

1. `www-data` writes an empty `<plugin_id>.install` or
   `<plugin_id>.remove` marker into
   `extensions.CONTENT_PLUGIN_REQUESTS_DIR`
   (`/var/lib/jen/plugin-requests/`) and triggers
   `jen-plugin-install.service` (§3.1) — the marker's *filename* is the
   only thing the privileged side reads from it; the file itself is
   empty.
2. `jen-update-root.py --plugins`, running as root, re-derives
   everything from `plugins/registry.json` fresh — the exact same
   fetch, tag-pinning check, and checksum verification §3.7 describes,
   duplicated into this standalone script rather than imported, since
   it can't import the `jen` package — then lands the verified files at
   `/opt/jen/plugins-installed/<id>`, `root:root`, mode `a+rX,go-w`:
   readable and executable by `www-data`, writable by nothing but root.
3. It writes a one-line `<plugin_id>.<action>.result` (`ok` or
   `error: <reason>`) back into the same request directory for the page
   to show, and deletes the marker. It never touches the database
   either way, same as the in-process path it replaces.

**QUEUED → CONFIRMED, not "queued counts as done" (v5.28.0).** Through
v5.27.0, `install_plugin()`/`uninstall_plugin()` wrote the `plugins`
table row, set `restart_pending`, and audited the action **before**
the root side had actually run — a request that failed root-side still
looked like a success everywhere except the (never-shown) result file.
`consume_plugin_results()` (`jen/services/plugins.py`) is now the only
thing that applies that state, and only once a `.result` file proves
the root side finished: it's called both from `plugins_page()`'s own
render and from the `install_status` poll route, so a result is picked
up on the very next page load even if the operator closed the tab
before the poller ever ran. `jen-update-root.py`'s own request loop is
symlink-safe end to end (the actual finding this rollup exists for): a
`www-data`-writable request directory being swapped for a symlink, or
one request being pre-created as a symlink to an arbitrary file, is
refused/unlinked-not-followed rather than giving root a path to
truncate or overwrite; a plugin swap renames the old live directory
aside before renaming staging into place, so a crash mid-swap leaves
either the old or the new copy fully intact, never a half-deleted
directory; and because a oneshot unit ignores a second `systemctl
start` while already running, the request loop drains markers in a
pass-until-stable loop instead of processing one batch and exiting, so
a request written while the run is already in flight is still picked
up in the same invocation.

**Apply before delete, restore instead of discard (v5.28.1).**
`consume_plugin_results()` used to delete the `.result` file and only
*then* apply it to Jen's own state — a crash or exception in that gap
lost the only authoritative record of what the root side actually did.
It now applies first and deletes only once that succeeds; an exception
leaves the file in place, logged, and retried on the next call (safe,
since every state change it makes — the DB row, the enable marker,
`restart_pending` — is idempotent). `_sweep_stale_plugin_dirs()`
(`jen-update-root.py`) had the same gap one step earlier: a crash in
the exact window between the swap's two renames — the live directory
already moved aside to `<id>.old-<ts>`, staging not yet moved into
place — left no live directory at all, and the sweep simply deleted
the `.old-<ts>` right along with the never-verified-complete
`.staging-<ts>`, discarding the one intact copy that existed. It now
groups leftovers by plugin id first: a live directory already present
means the swap finished and every leftover for that id is stale
(unchanged); a missing live directory with at least one `.old-<ts>`
restores the newest one back to live before deleting the rest
(including any staging copy, never a restore candidate); only staging
leftovers means an interrupted first-ever install, with nothing to
restore.

**A plugin's own DB migrations now gate whether it activates
(v5.28.1).** Through v5.28.0, a failing migration only logged loudly
(the v4.4.19 fix, `load_plugins()`) or, on the root path, was reported
back but still enabled the plugin. Now: the in-process installer
(Docker/dev) runs migrations against the manifest in the *staging*
copy before the crash-safe swap, so a failure leaves an existing
install completely untouched; the root path's `_apply_plugin_result()`
runs migrations itself (Jen has DB access there, the root-run request
processor never did) and refuses to enable a plugin whose migration
failed, recording `plugin_migration_failed:<id>` for a red "migration
failed — not enabled" chip on the Plugins page; and `load_plugins()`
only keeps the original v4.4.19 "load anyway" property for a version
that has *already* migrated cleanly once before
(`plugin_migrated_ok:<id>` matches the manifest's `version`) — the
case that fix actually targeted, an unrelated/format quirk on an
already-working install. A version that has never migrated cleanly, or
a newer version whose migration just failed for the first time, is not
loaded at all: running new code against a schema its own migration
never reached is worse than the plugin disappearing from the nav until
it's fixed.

`discover_plugins()` gained a third scan tier between the bundled tree
and the legacy writable one (§6.1) for this: `extensions.PLUGIN_DIR_ROOT`.
A plugin can transiently exist in both the legacy writable location and
the new root-owned one (mid-migration, or a box that installed before
v5.27.0) — the writable copy wins a tie of versions in that case, and the root
install's own final step deletes the writable copy once it lands,
so steady state converges on exactly one installed copy per plugin. `_plugin_dir()`
now searches the root-owned tree too (v5.28.0 fix — it didn't, so
Enable/Disable was a silent no-op for any plugin installed this way).

**Why not fold this into `jen-update.service` itself:** that unit's
entire contract is "no arguments, re-derive the Jen release to install."
Overloading it with a second, unrelated responsibility (which plugin,
which action) would mean either adding real arguments — reopening the
"nothing attacker-controlled reaches this script" property §3.1 depends
on — or inventing some other side channel for the same information,
which is just this marker-file design with extra steps. A second
fixed-argv unit keeps each privileged entry point doing exactly one
thing.

**Plugin OS-package dependencies ride the same split (v5.30.0, Q30).**
A plugin that shells out to a system binary (Network Discovery → nmap)
declares it in its manifest and registry entry as `"os_packages":
["nmap"]`. Jen's web process only ever *reports* what's missing
(`shutil.which`) and, on a systemd host, writes a third marker,
`<id>.deps`, and triggers the same zero-parameter
`jen-plugin-install.service`. The root-run script re-derives the
package list from the registry it fetches itself — the marker is empty,
and even a marker with contents is ignored beyond its filename — and
then applies its own **built-in allowlist** (`_DEPS_ALLOWED_PACKAGES`,
just `nmap` today) before running `apt-get install -y -qq --no-remove <pkgs>` (one
retry after `apt-get update`). The allowlist is the control, the same
philosophy as the Kea helper's op table (§3.3): a registry entry, or a
compromised one, can only ever ask for a package this version of the
script already agreed to install; widening it is a Jen release. The
result lands as `<id>.deps.result` and is consumed like an install
result (audit `PLUGIN_DEPS` / `PLUGIN_DEPS_FAILED`; no restart — the
plugin checks for its binary at call time). Docker and non-systemd
hosts see the `apt install` command instead, as before. Rule 8: the
unit and its argv are the same, and it is asked for the way §3.1 says
(a request file since 7.1.0-beta.3; a sudoers grant before it).

### 3.11 Multi-server change sets (v5.28.0)

Every route that pushes one config edit to more than one Kea server
(add/delete/edit a subnet, a shared network, DHCP options, client
classes, DDNS naming, D2 domains/keys) used to run the same
read → mutate → apply → restart loop independently per server, with no
knowledge of whether an earlier server in the loop had already
committed. A validation failure on server B left server A's write in
place; a concurrency conflict on B did too. `jen/services/kea_changeset.py`'s
`apply_change()` is now the one place this logic lives, in four phases:

1. **Plan** — read and mutate every SSH-configured server's config in
   memory. A "skip" outcome (e.g. "already applied there") is recorded
   as informational and that server drops out; any other non-"ok"
   outcome aborts the whole change set here, before anything is
   written anywhere.
2. **Preflight** — `test_config()` every remaining target. Any failure
   aborts the whole set, still before any real write.
3. **Commit** — `apply_config()` each target in order. If one fails
   (most commonly a concurrency conflict caught only at write time,
   since a sha check is inherently a write-time guarantee, not
   something preflight can prove in advance), every already-committed
   target is reverted, in reverse order, back to what `read_config_versioned()`
   saw for it in the Plan phase. `apply_config()`'s own commit call
   backfills `result["sha256"]` with a canonical sentinel when a
   v1/legacy write reports none (§3.3) specifically so this revert has
   a real value to guard its own `expect_sha256` with, instead of `None`
   — no guard at all. A revert that itself fails is reported as
   `rollback_failed` — a mixed state needing hand intervention
   (Servers → Config history → restore) — rather than silently retried
   or hidden. **v5.28.1** — the failure message now names three groups
   explicitly instead of one ambiguous "revert failed" line that read
   backwards: `still_new` (targets whose OWN revert call failed — they
   still have the NEW config, not the old one, despite the word
   "failed"), `rolled_back` (committed targets NOT in that set),
   `untouched` (the one target whose commit itself failed first,
   triggering the revert, and so was never written to at all).
   **7.0.0-beta.9 (Q223, AH2)** — an api target is judged by the daemon's
   own answer: its revert's `config-set` may have stood while its
   `config-write` was refused at the file, so "still have the NEW config"
   is said of file targets only; an api target gets its own line with the
   revert's result and is named in the group line as "did not complete".
   **7.0.0-beta.10 (Q224, AJ2, AJ3, AJ9)** — a rollback whose file is not
   proved is refused BEFORE its `config-set` (the file is Kea's own
   rendering of what the daemon runs, asked in both directions by
   `kea_api_config.mirrors`; a file with a key deleted is a hand edit),
   so the daemon and its file both keep the new configuration: such an
   api target is in `still_new`, like a file target, and no pending row
   is left behind. "Did not complete" is said only of an api target whose
   rollback was sent and did not finish.
   **v5.65.6 (Q95)** — a revert whose own *restart* fails (the previous
   config is back on disk but the daemon will not start on it) is the same
   state as the restart-phase rollback below: an `error` line, `rollback_failed`,
   the server in `needs_hands`, and the persisted Servers banner. It was a
   `warning` line and status `aborted`, which `record_outcome` never persists,
   so an operator could miss that Kea was down on a server that had just been
   "rolled back". A mixed case (one target's revert call fails, another restores
   but will not restart) lists both, each described for what happened to it.
4. **Restart** — attempted for every committed target regardless of
   whether another target's restart already failed. **v5.65.1 (Q90)** —
   if any restart fails, the change did not stand, so EVERY target is put
   back: `apply_config(before_cfg)` (guarded by the sha the commit
   returned) and a second restart, in reverse order. All back and
   running gives `rolled_back` (the failing restart's stderr tail is in
   the lines; `last_code` is `restart-failed`, so code-gated callers do
   not treat it as done); any revert or second restart that fails gives
   `rollback_failed` with `needs_hands` naming those servers and the
   by-hand line (Config history → restore, restart Kea there). Reverting
   only the failed server would leave the servers disagreeing — the state this module exists to prevent. Before
   v5.65.1 a failed restart left the NEW config on disk and the daemon
   down (`restart_failed`, "the config is still live and valid — restart
   it by hand"), which is false when the daemon cannot start from the
   config it was just handed; the system-boundary suite's scenario 3
   proved it and `restart_failed` is retired. `config.applied` is
   emitted only when the change stands.

   **Nothing here raises (v5.65.1).** Each host call in the preflight,
   the commit, the revert and the restart goes through `_safe()`:
   `kea_host.apply_config` and friends catch only the helper's own
   errors, so a refused SSH connection used to escape Phase 3 with the
   first server already committed (scenario 2). A raised error is now a
   recorded failure and the revert proceeds; a revert that cannot
   connect is `rollback_failed`.

   **Surfaced (v5.65.1).** `apply_change` records a `rolled_back` /
   `rollback_failed` outcome in the `changeset_attention` setting
   (`record_outcome`); the Servers page shows it as a banner with the
   failing lines until an admin dismisses it or a later change set
   succeeds.

   **A list of incidents, not one slot (v5.65.10).** The setting holds
   `{"incidents": [{status, service, summary, at, needs_hands, failed_restart,
   lines}]}`. Every rolled-back / failed-rollback outcome is appended (the same
   trouble again refreshes its incident; the list is bounded and drops clean
   rollbacks first), so a `rolled_back` on one server can never replace an
   unresolved `rollback_failed` on another, and two failed rollbacks show both
   servers. A clean run resolves each incident it covers: a `rolled_back` one
   always, a `rollback_failed` one only when the run was for the same service and
   covered every server in its `needs_hands`; the key is cleared when none is
   left. The pre-5.65.10 single-note shape is read as a list of one. Dismissing
   is an admin action and clears all of them.

**Author Kea Config is a change set too (v5.68.0-beta.15, Q150).**
`routes/settings/authoring.py` used to loop `for server in KEA_SERVERS`
calling `apply_config` per server: no preflight of the other targets, no
expected sha (so "overwrite" replaced whatever was on each host at commit
time, whatever the preview showed), no rollback, and Jen's own
`[subnets]`/`[subnets6]` written when ANY server succeeded. Two additions let the
four phases above apply to it unchanged. **A per-target candidate**
(`candidate_for(server, cfg)`, with `tls_paths_for(server)`): the config each
server gets is its own (its interfaces, its bind address, its TLS files), built
for every server BEFORE the first write - a server whose candidate cannot be
built stops the whole thing. **An absent-is-expected target**
(`absent_is_expected=True`): a host that answers and has no config file is a normal
target with expected sha `""` (the helper's own "must not exist") and
`allow_overwrite=False` at commit, so a file that appeared in the meantime is never
overwritten; a host that cannot be READ (SSH down, a helper that answers badly) is
not "absent" and aborts. The preview reads each server's file state and the form
carries it back as `base_sha_<id>` (`""` = no file): "overwrite" then means
"replace the file I previewed", never "replace whatever is there", and an existing
file with no previewed sha is refused. Rollback is the same phase 3 revert with one
more case: a target that had NO file before is put back by REMOVING the file Jen
wrote (`kea_host.remove_config` -> the helper's `remove-config` op, guarded by the
sha Jen's own write reported and taken under the same `.jen_lock`, so a file
someone else has since replaced is left alone); a host without that op (an older
helper, the legacy path) cannot do it, which is a `rollback_failed` incident naming
the file to delete by hand. `restart=False`: authoring never restarts the daemon.
Jen's `[subnets]` is written only on `status == "ok"`. A source test refuses any
route that calls `apply_config` inside a loop.

**The starter configuration lists the MySQL backend hook (Q270, BS5).** Kea 3 loads its MySQL backend as a hook library. A starter `kea-dhcp4.conf` that named a MySQL lease or hosts database but listed only `libdhcp_host_cmds.so` and `libdhcp_lease_cmds.so` passed Jen's `kea-dhcp4 -t` preview and never started on kea-dhcp4 3.0.5 ("unknown database type: mysql"). `kea_authoring.MYSQL_BACKEND_HOOK` (`libdhcp_mysql.so`, a bare file name as `kea-dhcp4 -t` accepts one) is now listed once in `hooks-libraries` exactly when the starter names a MySQL database, and never for `memfile`. The authoring page says beside the preview result: "A passed test does not start Kea: after applying, check that the service is running." What it does not fix: kea-dhcp4 3.2.1 and 3.3.4 refuse the starter's clear-text control-socket `password` at `-t` ("use of clear text 'password' is NOT SECURE"), with or without a database, and 3.0.5 accepts it. The preview shows that refusal and keeps "Write this config" disabled, so nothing is written that cannot start, but on 3.2 and later the starter cannot be used with the direct control socket. What starts there is `authentication.directory` with a `user-file` or `password-file` on the Kea host, and a file written on the Kea host is a helper op. Registered, and a helper build when it is done.

**Everything Jen does locally joins the transaction, and the transaction only runs on an engine that can roll back (v5.68.0-beta.16, Q151).**
(1) `finalize(result)`: `_run_change` gains a callback that runs after every target committed (and restarted, when `restart`). Author Kea Config's
`write_subnets_config` used to run after the "ok", in the route, with only `ValueError` caught: an `OSError` 500ed with Kea changed and Jen's map old, and a
Kea-valid, Jen-invalid subnet name failed after every server had already committed. It now runs inside the change set: if it raises, EVERY target is put
back exactly as for a failed restart (`_put_everything_back`: the previous config re-applied, or the file Jen created removed), a revert that fails is
`rollback_failed` (an incident on the Servers page), and the result is `rolled_back` with `last_code == "finalize-failed"` - never ok; the exception's own text
is logged, not shown. `_parse_subnet_lines` also validates every typed name with `invalid_subnet_name_reason` before the preview and before the change
set starts. (2) `helper_only`: `kea_host.test_config`/`apply_config` take `helper_only=True`, which refuses with `HELPER_REQUIRED` instead of falling back to the
legacy `sudo python3` script, and `apply_change(helper_only=True)` passes it to every host call including the restore. Author Kea Config checks
`kea_host.helper_build()` (one live `version` round trip) on EVERY target before anything else and refuses unless each is at build 13 or later - the build with
`remove-config`, the only way "put it back as it was" is true for a file Jen created: a helper-less target used to be written through the legacy script and then
could not be undone (A written, B failing, `rollback_failed`, A keeps the file). A host that cannot be reached is reported as unreachable, not as "needs Update
helper". The legacy script (`kea_authoring.render_author_config_script`) is NOT deleted: it is the banner-warned fallback that still serves a helper-less host's
single-step edits and CLAUDE.md keeps it through 5.x; it is reached only behind a `helper_only` guard (test: the S5 sweep), and it writes private from its first
byte now (a mkstemp temp, the backup made with the original's owner and mode, a new file root:<directory group> 0640).

**What this does NOT cover.** `install_kea_binary`/`check_kea_binaries`, HA
actions, and the Windows import wizard (which has its own single-primary-server
preview==apply guarantee — see the wizard's own code) are unchanged by this module.

**Why a restart failure now reverts (v5.65.1).** The pre-5.65.1 design
argued that reverting a valid config over a service problem throws away
a good config. In practice the restart has already stopped the old
process, so "leave the config and restart it by hand" left the operator
with a stopped DHCP server and an unexplained new file; the maintainer
chose the invariant — a change set either stands or every server is
back where it was — over the banner. Jen's own bookkeeping (`SUBNET_MAP`,
the audit log) is written only when the change stands — `status` is
`"ok"`, `"nothing"` (every target was a no-op skip) or `"noservers"`
(nothing SSH-reachable to push to); `kea_changeset.NOT_APPLIED`
(`"aborted"`, `"rolled_back"`, `"rollback_failed"`) leaves it untouched,
matching whatever actually ended up on the Kea servers themselves.

**Fail closed when a v1/legacy host can't be reread (v5.28.1).**
`_jen_side_conflict()`'s best-effort compare (§3.3) used to return
`None` — "no conflict, proceed" — when the reread itself failed (host
unreachable, SSH error), on the reasoning that a transport failure
isn't evidence of a real conflict. In practice that meant the one host
Jen can't verify is exactly the one it wrote to anyway: an unreachable
server now refuses the write outright, with a plain "could not verify
the current configuration — no changes were written" rather than
guessing that nothing changed underneath it.

**The Kea logging card (Q249, INV-017).** One more caller of `apply_change`, for ONE server at a time (`servers=[server]`): `kea_log_trace.change_log_output` rewrites the
`kea-dhcp4` logger's `output-options` (the pure edit is `kea_config_edit.set_logger_output`) so Kea writes its log to the journal, to a file under `/var/log/kea`, or to both. It is
a change set like any other - the server's own transport, preflight, Config history, revert - with one addition, because Kea answers "Configuration successful." for a file it may
not write and then logs nothing: for a file choice, after the change is in force, Jen sends the running kea-dhcp4 one request that carries a value made for that change
(Q252: `jen-log-proof-` and 32 random characters; at INFO and DEBUG the name of a command Kea does not know, at WARN and ERROR an unknown key of a `config-test` Kea refuses
and does not apply; since Q255 every line that can be written at the logger's severity is asked for, `kea_config_edit.logger_proof_asks`, the first try asking for the first alone, and either one is the proof - Jen holds no name of a Kea logger; when none arrives and the configuration has logger entries besides `kea-dhcp4` the change is judged as at FATAL and NONE), reads the last 1000 lines of the file through the helper's existing `tail-log`
(its cap), and a tail with no whole line of Kea's own pattern carrying that value puts the
previous logger back through a second change set. At FATAL and NONE Kea writes nothing Jen can ask for, and there are two outcomes that stand: a file that was not there and
that Kea created is the proof, and a file the logger already named stands and says it was not checked (`unchecked`) while the change takes no output away. Anything else is put back. A change set that fails part way and
cannot undo itself is answered `change-failed` with what the daemon runs now and an audit row. A change that stands on a file is recorded as a read of that server's log
(`client_problems.note_read`), so the Problems sweep's Health row follows at once. The
write, the proof and the put-back are seconds apart and are two change sets, so the server is held across all three (`kea_log_trace.hold_log_output`, a set in the one serving
process): a second save of that server and a turn-on of investigation logging for it are refused meanwhile, never queued. No new helper op, no `sudo` string, no `ssh` from a route. It is refused while investigation logging is on or
unresolved for the server (the marker, Jen's record, or the host's session), because that restore may remove the whole logger entry.

### 3.12 The Jen-managed Kea CA: a CA private key on the Jen host (v5.29.0)

Settings → Kea → "Set up direct socket" (https) makes Jen a certificate
authority for the Kea control link: `jen/services/kea_tls.py` keeps a
private CA at `/etc/jen/ssl/kea-ca.key` (EC P-256, 10 years), issues a
5-year server certificate per (server, daemon) that the helper's
`install-tls` op (§3.3, protocol v4) lands under `/etc/kea/tls/<service>/`,
issues Jen's own client certificate, and writes the daemon's socket
with `cert-required: true`. The daemon then accepts no client but Jen.
That is the point: a control socket that accepts any client with the
basic-auth password is exactly as strong as that password crossing
the wire, and ISC's own guidance for `http` sockets is "in the clear".

**The tradeoff (maintainer decision, 2026-09-13):** the CA's private
key lives on the Jen host, readable by the Jen service user (written
mode `0600` by that user; the key never leaves the host). A
compromised service user can therefore mint a client certificate that
every Kea daemon on Jen's CA accepts. Accepted because that same
service user already holds the SSH key that pushes root-level
configuration to every Kea host (§3.3) and the Kea API credentials
themselves — minting a certificate adds no capability it doesn't
have, only *persistence* beyond a credential change. The mitigation
for persistence is **Rotate Kea CA**: a new CA and client certificate,
new server certificates pushed to every host, after which nothing
signed by the old CA is trusted anywhere. The alternative considered
— a CSR flow where each Kea host generates its own key and Jen only
signs — was rejected: the server key would ride the same SSH channel
the whole config already does, so it gains nothing, while making a
one-click setup a four-step one. Moving the *signing* behind the
existing root request/execute split (§3.1's pattern) so the CA key is
root-only and the service user can only request a certificate is the
noted future hardening; it is not built.

**Two rules the flow makes true.** (1) *Probe, then commit.* Jen writes
its own configuration (URL, mode, trust anchor, client certificate)
only after the new socket has answered a `version-get` **and** a
`config-get` that identifies as the intended daemon — a Control Agent
still listening on the same host answers `version-get` identically,
which is the 2026-09-13 dashboard-blank trap (§3.11's D1) that this
path cannot reproduce. The probe uses the CA and client certificate
Jen has *not* adopted yet (explicit `verify`/`cert` overrides on the
probe), so a failed probe leaves Jen's settings exactly as they were.
(2) *Material before reference.* `install-tls` runs before the config
that references the files is applied, and the apply carries the three
paths as `tls_paths`, so a missing file is a `tlsmissing` preflight
refusal, never a daemon restarted into a config it can't load. Rotate
is staged the same way: new CA and client certificate written beside
the live ones as `.next`, every server pushed, restarted and probed
with the staged material, promotion only when all of them answer; a
failure part-way re-issues the already-pushed servers from the still-
live old CA. Jen never sets `api_tls_verify = false` through this
path, and never overwrites an `api_ca` that isn't its own — an
operator who brought their own CA keeps it and configures https by
hand, as before.

**The server keys Jen keeps (v5.69.0-beta.18, Q187).** `kea-servers/<id>-<service>.key` (0600) is the key the host was given, kept beside the certificate copy so that an https change that fails can put the certificate the daemon had back (`.crt.prev` / `.key.prev`, one generation, retired when the operation stands). It adds no capability: the CA key that mints any certificate already lives on the same host (the recorded tradeoff above), and a compromised service user already holds the SSH key that pushes root-level config to every Kea host. A certificate installed before this release, or by hand, has no local key and no earlier copy: its replacement cannot be undone, and says so (the `tls-not-restored` incident).

**Why not Let's Encrypt.** ACME issues server certificates for names
it can validate; the Kea link needs *client* certificates, and homelab
management addresses are RFC 1918 IPs with no public name. Let's
Encrypt for Jen's own web UI is a separate, legitimate feature and
unrelated to this.

### 3.13 The theme system: a superadmin-authored custom palette reaches every page as unescaped CSS (v5.55.0)

`jen/services/theme.py` generates every color/radius token block
`base.html` emits, via Jinja's `|safe` — including the install's own
custom palette, when Settings → Appearance → Theme has one saved. `|safe`
means Jinja's normal HTML autoescaping does not run on that string; it
reaches every authenticated page's `<style>` block exactly as written.

**The boundary is `validate_palette()`, not the render path.** Every one
of the eleven color fields is checked against `^#([0-9a-f]{3}|[0-9a-f]{6})$`
(case-insensitive) before it is ever written to the `settings` table —
`url(`, `;`, `}`, `expression(`, a named color, an 8-digit alpha hex,
anything that isn't exactly a 3- or 6-digit hex value, is rejected at
save time, not sanitized. `render_css()` does not re-validate; it trusts
that whatever is in the `theme_custom` setting already passed that
check. This is the same shape as `jen_config_edit.py`'s pure edit
functions and `kea_authoring.py`'s config generation elsewhere in this
app: one narrow, well-tested function is the entire trust boundary, and
everything downstream of it is allowed to trust its output completely.

**Why `|safe` at all, rather than escaping and losing the CSS.**
Autoescaping a CSS value would just print the literal string `--bg:
%2523...` instead of coloring the page — HTML-escaping is the wrong
tool for a value that has to remain CSS. The alternative (an inline
`style=""` per element, or a `<style>` block built with string
concatenation instead of Jinja) doesn't change the trust question:
either way, a string a superadmin controls ends up as literal CSS on
every page, and the only real question is whether that string was
validated first. It was, at write time.

**Why superadmin, not admin.** Unlike nav color/logo (Settings →
Appearance → Branding, admin-accessible, pre-dates this), a custom
theme palette is CSS every authenticated user's browser parses, and the
install *default* theme changes what every viewer sees before they've
chosen one for themselves — the same trust tier as the other
install-wide, non-per-subnet settings in this blueprint
(`jen/routes/settings/theme.py`'s three routes are all
`@superadmin_required`).

**What this does not protect against.** A malicious superadmin can
already do far more damage through Settings → Kea, Database, or the
Kea-host SSH surface than a color palette allows; this boundary exists
to keep a *non*-malicious superadmin's typo (a stray `<` in a form
field, a copy-pasted value with trailing garbage) from becoming a
broken `<style>` block or, worse, closing it early — not to defend
against a superadmin acting in bad faith.

### 3.14 Per-server capabilities: one place that knows what a Kea server can do (v5.64.0)

Availability used to be decided by whoever needed it, from the raw
ingredients — a helper version compared to a threshold, a Kea version tuple,
"is this direct mode" — and each site worded its own reason. The helper-version
gate alone lived in three places (the SSH card's button, the installer's
"already" answer, the feature's own check), which is what the old rule
"change all three together" was guarding against.
`jen.services.capabilities` is now the single answer: `derive()` (pure — no
I/O) turns a Kea version, the connection mode, the recorded helper version and
the Dhcp4 config Jen already caches into a frozen `ServerCapabilities`;
`for_server(id)` gathers those inputs (memoised per request, the Kea version
cached 60 s per server, dropped by a Health Center refresh) and calls it;
`ServerCapabilities.why(name)` is the one sentence a page shows when a
capability is off. Health Center → Kea → "Server capabilities" lists what is on
and off per server, built from the status rows that run already fetched.

| Capability | On when | Derived from |
|---|---|---|
| `control_agent` | Control Agent mode and Kea < 3.2 (`ca_deprecated`: 3.0–3.1; `ca_removed`: ≥ 3.2) | mode, Kea version |
| `direct_control` | Jen is in direct mode | mode |
| `direct_socket` | Kea ≥ 2.7.2 (unknown counts as yes) | Kea version |
| `helper` / `tls` / `trace` | a helper version is recorded / ≥ 4 (`install-tls`) / ≥ 5 (`tail-log`) and SSH is configured | recorded helper status, SSH host |
| `packet_stats`, `config_test` | the server answered `version-get` | reachability |
| `packet_drop_reasons` | Kea ≥ 3.2 (the extra `pkt4-*` counters, Q52) | Kea version |
| `ha_commands`, `lease_cmds`, `host_cmds` | `libdhcp_ha.so` / `libdhcp_lease_cmds.so` / `libdhcp_host_cmds.so` loaded | Dhcp4 `hooks-libraries` |
| `ddns` | `dhcp-ddns.enable-updates` is true | Dhcp4 config |
| `kea32_ready` ("Kea 3.2 control transport"; whether Kea 3.2 starts on the configuration is Health's "No credentials in clear text") | direct mode and (no SSH, or the helper is current) | mode, helper, SSH |

Two things it does not pretend. A server that never answered has no version, so
every version-gated capability is off and `reachable` says why. The hook- and
DDNS-derived capabilities come from the config Jen already caches for the
ACTIVE server; another server's config is not fetched for a capability
lookup, so they are off there with a `why()` that says Jen has no config to
read (`hooks_known` is the flag). A host Jen has never heard from
(`helper_known` False) is not the same as one recorded as having no helper:
Trace still makes its one attempt on the former and refuses the latter
without touching SSH. It also attempts a host recorded with an OLD helper
(below v5): a recorded version can be stale, and the attempt is how Jen
learns the real one, so the route gates on `helper` (known missing), not on
`trace`, which is what pages display. `tests/test_capabilities.py` pins the derivation table
and a scanner proving no route re-derives any of this itself;
`tests/kea_compat/` checks the derivation against the real daemon.

### 3.15 The unauthenticated surface (v5.66.0-beta.4, Q106)

Every route below answers with no session cookie and no API key — named here
once, together, rather than left implicit route by route. `tests/test_public_surface.py`
walks the real URL map and pins this as the exact set; a route that starts
answering anonymously without being added here on purpose fails that test.

- **`GET /api/v1/health`** — the self-updater's version confirmation and a
  recovery restore's health poll both need to reach it before Jen has ever
  had a chance to authenticate anyone; it answers `jen_version` alone
  (v5.65.12, Q101), never Kea's state.
- **`GET /api/v1/openapi.json`** — the OpenAPI document describing this same
  API surface. It's built from one static dict (`jen/routes/api_spec.py::build_spec`)
  with no database access; the only instance-specific values it ever carries
  are `info.version` (already public on `/api/v1/health`) and
  `servers[0].url` (the request's own host, reflected back) —
  `tests/test_api_spec.py` pins that as a property, not an implementation
  detail to trust. A caller with the spec in hand learns nothing about a
  real install it couldn't already infer from the source, which is public.
- **`GET /login`, `GET /login/oidc`, `GET /login/oidc/callback`, and the
  mid-flow MFA/passkey steps (`/mfa/verify`, `/mfa/enroll`)** — no route in
  the sign-in sequence can require a session, since a session is exactly
  what it produces. Every one of these fails closed on its own terms
  (a bad password, an expired pending-MFA state, a locked-out IP) rather
  than by inheriting a generic auth gate.
- **`GET /static/<path:filename>`, `GET /content/icons/<name>.svg`,
  `GET /content/branding/<filename>`, `GET /favicon.ico`** — page assets:
  CSS, JS (including the vendored htmx and Chart.js), the PWA manifest
  (`static/manifest.webmanifest` — deliberately no service worker, see
  `tests/test_pwa_manifest.py`), an uploaded custom icon, the nav logo, the
  favicon. The same posture browsers already assume for anything an
  unauthenticated `<img>`/`<link>` tag can reference.
- **The HTTP→HTTPS redirect** (`jen/httpredirect.py`, only running when SSL
  is configured) — a separate stdlib HTTP server on port 80, outside the
  Flask app and its URL map entirely; it does exactly one thing, an
  unconditional redirect to the HTTPS URL, and never touches a session.

Everything else — every other `/api/v1/*` route included — checks a session
or an API key before doing anything else, several of them (`/api/v1/subnets`,
`/api/v1/servers`, `/api/v1/leases`, `/api/v1/devices`, `/api/v1/reservations`,
`/api/v1/events`, `/api/v1/timeline/<mac>`, `/api/v1/health/kea`,
`/api/v1/health/checks`, `/api/v1/health/readiness`, and since Q279
`/api/v1/subnets6`, `/api/v1/leases6`, `/api/v1/reservations6`) with a hand-rolled
`_api_auth()` check as the first line of the view rather than a decorator —
which is exactly why `tests/test_public_surface.py` drives real anonymous
HTTP requests instead of scanning for `@login_required`-shaped decorator
names: a static scan would have missed every one of them.

### 3.16 Plugin table ownership, derived from a manifest's own migration DDL (v5.66.0-beta.5, Q107)

Before this Q, every export/backup/recovery-bundle/restore path in
`jen/services/dbexport.py` worked off one fixed constant, `JEN_TABLES` — the
26 tables Jen's own core schema owns. None of the 20 tables the 7 bundled
plugins own (`ds_targets`, `ipam_subnets`, `sp_ports`, `wd_checks`, …) were
ever in it, so every backup, scheduled or manual, and every recovery bundle
silently dropped every plugin's data. Worse than losing it outright: restoring
one also restored its stale `plugin_schema_migrations` rows, and
`load_plugins()` reads "migration already applied" as "table already
exists" — so the table was never recreated either, on that install, ever,
until someone noticed and intervened by hand.

The fix is a derivation, not a second registry to keep in sync by hand.
`jen/services/plugins.py::owned_tables(plugin_id)` parses (never executes) the
plugin's own `manifest.json` `db_migrations` DDL — every `CREATE TABLE`,
`DROP TABLE`, `RENAME TABLE`/`ALTER TABLE … RENAME TO` — and derives the set
of tables that plugin owns *right now*, after every migration it ships. A
plugin whose ownership can't be expressed as "whatever my own DDL creates"
(a table named by a computed/legacy migration, say) can override it with an
explicit `"backup_tables": [...]` array in its manifest instead — checked for
the same collisions (against `JEN_TABLES` and against every other plugin's
own tables) either way. `all_owned_tables()` enumerates which plugins are
actually installed via `discover_plugins()` — a real directory scan, the
same one `load_plugins()` itself uses — and calls `owned_tables()` for each,
giving `dbexport.py` one derived universe of "every table any export/backup/
restore path ever needs to know about" with no manually maintained list
anywhere to fall out of sync. Deliberately never Jen's own `plugins` DB
table: that table is write-only bookkeeping the registry-install flow
populates (`record_plugin_row()`), and plain `enable_plugin()` — the only
way a bundled plugin ever actually gets enabled — never touches it at all,
so querying it here would silently miss every bundled plugin's data (caught
by system-test scenario 15, which enables plugins the ordinary way).

`dbexport.export_tables()` is that universe (core `JEN_TABLES` plus every
currently-installed plugin's owned tables) and is now the one thing behind
every export path — the manual "Export" tab, both scheduled and on-demand
backups, and the recovery bundle all call it, so a plugin installed today is
in tomorrow's 3 a.m. backup with no code change anywhere else. A restored
export's `_meta.format: 2` carries `plugin_tables: {plugin_id: {version,
tables}}` — the per-plugin scope the restore side needs; a pre-Q107 export
has no such key (`format: 1`) and is handled as its own path below.

The restore order in `dbexport.import_jen()` is fixed, and deliberately never
trusts a migration row over checking the table itself exists:

1. **Core tables import first, except `plugin_schema_migrations`** — its
   rows from the file are never restored as-is; a stale "already applied"
   row is exactly the bug above.
2. **For each plugin named in the export whose code is on THIS machine**,
   its `plugin_schema_migrations` rows are cleared and its migrations are
   re-run through the normal runner (`run_plugin_migrations()`) — its tables
   come from the CODE's own `CREATE TABLE IF NOT EXISTS`, never from DDL
   embedded in the export file, and the migration rows that mark it done are
   the runner's own, not the file's.
3. **That plugin's row data imports** the same column-intersection way core
   tables always have — a column added to the schema since the export just
   takes its default.
4. **A plugin named in the export whose code is NOT here is skipped**, named
   in a warning; its data is untouched in the file/bundle, ready for a later
   install of that plugin to bring back.
5. **A format-1 export** (everything before this Q — never carried plugin
   row data to begin with) has no per-plugin scope to read, so every
   *currently installed, code-present* plugin gets the same clear-and-rerun
   migration treatment, for the same "never trust a stale migration row"
   reason — it recreates the schema even though there was never any row data
   in the file to go with it.

`dbexport._plugin_invariant_violations()` checks once, at the end of any
restore, that the invariant actually holds — a recorded migration always
implies its table exists — and reports it as a warning line if it doesn't.
It is deliberately not a hard failure: the real, permanent fix is
`jen/services/plugins.py::self_heal_missing_tables()`, called from
`load_plugins()` before a plugin's normal migration check on every Jen
start from now on. It detects exactly this "migration recorded but table
missing" state per table and repairs it the same way — clear the migration
row, re-run — which also means an install broken by a *pre*-Q107 restore
repairs itself the next time Jen starts, no manual intervention needed. It
emits a `plugin.schema_repaired` event and a `PLUGIN_SCHEMA_REPAIRED` audit
row when it actually heals something, so a repair is visible, not silent.

### 3.17 Configuration over the daemon's API (7.0, shipped in 7.0.0-beta.1; written from Q211's rows)

Round 12 (Jen 7, "no root anywhere") changes how Jen writes a Kea server's configuration: over the daemon's own API (`config-get`, `config-test`, `config-set`, `config-write`, `config-hash-get`) instead of an SSH file replacement and a restart. This section was the design and is what shipped (Q212); it is written FROM facts, not from the ARM: every sentence below ends with the row of `tests/kea_compat/test_config_write.py` that made it a fact and the versions it held on. The rows run in `.github/workflows/kea-compat.yml`, step "Configuration over the API", against ISC's own `kea-dhcp4` 3.0.5 (LTS), 3.2.1 (stable) and 3.3.3 (dev, informational) - the run behind this text is 41569855631 on 7ab67d4 - and the job summary carries the per-version tables ("Configuration over the API (Q211)"). Every recorded fact was identical on the three versions (only timings and inode numbers differ), so the marker after a sentence is the same for all of them. The rows talk to the daemon's own HTTP control socket (Jen's direct mode); the Control Agent (3.0 only; gone from 3.2) was not exercised. The transport (`jen/services/kea_api_config.py`) is built from it, and where this section says "(recorded, not asserted)" a row is an extra the entry did not list.

**The five properties, as facts.**

- `config-get` is not redacted. The lease and hosts database passwords come back in plain text, so the transport carries secrets in both directions and its replies are never logged or stored unencrypted (row: test_01, 3.0.5 ✓ 3.2.1 ✓ 3.3.3 ✓). The reply is the daemon's section plus a digest - `{"Dhcp4": {...}, "hash": "<64 hex characters>"}` under `arguments` - and the hosts backend comes back as the list `hosts-databases` although the file was written with `hosts-database`, so a reader accepts both shapes (row: test_01, 3.0.5 ✓ 3.2.1 ✓ 3.3.3 ✓).
- The digest is on `config-get`, on `config-set` and on `config-hash-get`, in every case under `arguments.hash`, and the three agree when nothing changes between the calls (row: test_01 and test_02, 3.0.5 ✓ 3.2.1 ✓ 3.3.3 ✓). A reply without a digest is therefore a failed read, never a reason to ask `config-hash-get` instead: the two calls are not the same instant.
- A Jen mutation applies live. `kea_config_edit.add_subnet4` on the configuration `config-get` returned, passed through `config-test` and then `config-set`, answers result 0 ("Configuration successful.") with a new digest equal to what `config-hash-get` then reports; `config-get` shows the new subnet; and a `host_cmds` reservation round trip still works afterward, so the database hooks survived the reconfigure with no restart (row: test_02, 3.0.5 ✓ 3.2.1 ✓ 3.3.3 ✓). One `config-set` and one digest read took 30 to 44 ms on a CI runner (row: test_02, 3.0.5 ✓ 3.2.1 ✓ 3.3.3 ✓).
- A bad `config-set` leaves the old configuration serving ONLY when Kea's parser refused it (Q282, T11: measured on kea-dhcp4 and kea-dhcp6 alike, 3.0.5, 3.2.1 and 3.3.4, three refused documents each followed by the daemon's own `config-get`, `config-hash-get` and a lease command): a refusal at the lease database or the commit (`max-queue-size` 0 with updates on, a lease file in a missing directory) leaves the old document, the same hash and NO lease manager, and a refusal at the D2 client's start (a `sender-ip` that is not the host's) leaves the NEW document and a new hash; the process is alive in every case. So `kea_api_config._after_a_set_failure` sends the previous configuration again and proves it by `config-get` (`set-failed` says so; a previous configuration that is refused too, or a daemon that does not answer, is `unverified` or `noanswer` and needs hands). Since Q283 only Kea's own answer to a `config-set` proves that set, the change or the undo: one that got no answer is sent again, the same document, up to `SET_ATTEMPTS` times (two; `_set_until_answered`), and one never answered needs hands whatever `config-get` then shows, because that reply is the same when the set never arrived and when it was refused and left no lease manager. The pending record such a change leaves is settled on the same proof (`_reconcile_pending`): the next change, or *Settle it now*, sends the daemon the configuration it shows (never the recorded change, which is a subset of it when somebody added to the daemon since), and removes the record - the daemon shows the digest before the change - or writes the file - it carries the change - only when Kea accepts that set; a refusal leaves the record and writes nothing. A settlement sends nothing to a daemon that is not in write mode Live API; the switch of that daemon back to Live API settles its record as part of the switch. A document with no `control-sockets` takes the control channel away even when the set is refused, so the API-only guard holds `control-sockets` for kea-dhcp6 as for kea-dhcp4, and kea-dhcp6's `server-id` (whose identifier `config-get` upper-cases and shows as empty when persisted, and which REPLACES the persisted DUID when sent) is a key the API path never changes (`SERVER_ID_SENTENCE`). A pool outside its subnet's prefix is refused with result 1 and Kea's own words ("a pool of type V4 ... does not match the prefix of a subnet"); the digest and the subnet list are unchanged, and a reservation round trip still works (row: test_04, 3.0.5 ✓ 3.2.1 ✓ 3.3.3 ✓). The evidence of a change is still the daemon's own `config-get` afterward, never the reply's text (row: test_02, 3.0.5 ✓ 3.2.1 ✓ 3.3.3 ✓).
- `config-write` persists, and the persisted file is what a restart serves. Sent with no filename it answers result 0 with the filename and the size; the file is JSON with the single top-level key `Dhcp4`, carries the new subnet and the database password in plain text; and after a graceful stop and start of the same container the subnet is there and the digest is the one `config-set` returned (row: test_03, 3.0.5 ✓ 3.2.1 ✓ 3.3.3 ✓). **This answers §3.3's reason** for not using the API ("a live-only API change is lost on Kea's next restart unless something also rewrites the file"): `config-set` followed by `config-write` is not lost (row: test_03, 3.0.5 ✓ 3.2.1 ✓ 3.3.3 ✓). A revert is the same two calls with the earlier configuration, and it returns the daemon to a configuration canonically equal to the original with the original's digest (row: test_90, 3.0.5 ✓ 3.2.1 ✓ 3.3.3 ✓).

**What config-get adds.** `config-get` does not return the file the daemon started from: it returns the whole configuration the daemon runs, with Kea's defaults written out. Against the compatibility file (a short file Jen's own builder wrote) the reply carries 45 more keys at the top of `Dhcp4` (among them `allocator`, `authoritative`, `ddns-*`, `dhcp-queue-control`, `echo-client-id`, `expired-leases-processing`, `host-reservation-identifiers`, `hostname-char-*`, `match-client-id`, `multi-threading`, `next-server`, `option-data`, `option-def`, `reservations-*`, `sanity-checks`, `server-hostname`, `shared-networks`, `store-extended-info`, `t1-percent` and `t2-percent`), 13 more keys in every subnet (`4o6-interface`, `4o6-interface-id`, `4o6-subnet`, `allocator`, `cache-threshold`, `calculate-tee-times`, `max-valid-lifetime`, `min-valid-lifetime`, `reservations`, `store-extended-info`, `t1-percent`, `t2-percent` and `valid-lifetime`) and an empty `option-data` in every pool (row: test_08, 3.0.5 ✓ 3.2.1 ✓ 3.3.3 ✓). It also renames one key: the file's `hosts-database` comes back as the list `hosts-databases` (row: test_01 and test_08, 3.0.5 ✓ 3.2.1 ✓ 3.3.3 ✓). **So a form that reads a value as "inherited from the global" on a server changed over the API reads it as SET** - a subnet's `valid-lifetime`, its minimum and maximum, its `t1-percent` and `t2-percent` and its allocator are present on every subnet with the value they inherit, and a mutation function treats an expanded value as the value that runs, never as one an operator chose (row: test_08, 3.0.5 ✓ 3.2.1 ✓ 3.3.3 ✓). The `hash` beside `Dhcp4` is not part of the configuration: sent back, `config-set` refuses it ("Unsupported 'hash' parameter.", result 1) and the daemon keeps serving, so Jen strips the digest from what it reads and never sends it (row: test_08, 3.0.5 ✓ 3.2.1 ✓ 3.3.3 ✓). A `config-set` of the whole expanded configuration takes 20 to 30 ms (row: test_08, 3.0.5 ✓ 3.2.1 ✓ 3.3.3 ✓). The digest the daemon returned from `config-set` is the digest of THAT configuration wherever it runs: a second daemon started on Jen's own canonical rendering of the running configuration (written through the container's shell) reported exactly the digest the first one returned from `config-set` and from `config-hash-get`, on every version (row: test_08, 3.0.5 ✓ 3.2.1 ✓ 3.3.3 ✓). A digest is therefore comparable across a restart and a reload of the same configuration, and still never computable by Jen: it is only ever compared with another digest the daemon gave.

**Jen's own transport against a real daemon (Q212, rows 09 and 10).** `kea_api_config.apply` with the product's own `add_subnet4` took 70 to 80 ms against the real daemon, the digest it returned was the one `config-hash-get` then reported, exactly one revision row of kind `kea` was written, `revert` put the daemon and its file back, and a change interrupted between `config-set` and `config-write` was found by the next read and finished (row: test_09, 3.0.5 ✓ 3.2.1 ✓ 3.3.3 ✓, run 41703269176 for the first two facts; the third needed the fix below). **The daemon never reports a candidate back equal to what it was given** (row 08: Kea writes its defaults into every subnet), so the two places that compare "what the daemon runs" with a candidate - a `config-set` that got no answer, and a pending record - ask whether the running configuration CARRIES everything the candidate said (every key present with an equal value, lists the same length and elementwise the same), and ask the BEFORE state first (a candidate that only deletes is a subset of the configuration it came from). The first run compared for equality and never recognized a change it had made; the second, as a subset, was stopped by one string: Kea renders a pool Jen wrote as `10.97.0.100 - 10.97.0.200` back as `10.97.0.100-10.97.0.200`, so spacing in a POOL string is formatting and is ignored (every other string compares exactly - `kea_api_config.SPACE_INSENSITIVE_KEYS`, Q216 BF5); the third settled the interrupted change on all three versions (row: test_09, 3.0.5 ✓ 3.2.1 ✓ 3.3.3 ✓, runs 41703269176, 41712142556 and 41712853187). Row 10 (the same over dhcp6) could not be built: the image's entrypoint is `kea-dhcp4` and `kea-dhcp6` is not in it (`exec: "kea-dhcp6": executable file not found in $PATH`, all three versions), so dhcp6 joined D2 on the file path (row: test_10, skipped on 3.0.5, 3.2.1 and 3.3.3). (Q282) kea-dhcp6 is served over the API since 7.4.0-beta.3 and every guard of this section holds for it by the same code: `tests/test_q282_transport6.py` runs the guard classes of `tests/test_kea_api_config.py` and `tests/test_kea_api_probe.py` for both daemons against a stateful fake of each, and the proof of kea-dhcp6's file rests on the daemon's own clock from a helper at build 23 (the real run: `jen-kea-helper`'s own `config-loaded` against a real kea-dhcp6 on 3.0.5, 3.2.1 and 3.3.4, Q282).

**Which keys are Kea's own defaults (Q217, AB6; row 12).** Whether a file is the daemon's configuration is asked in both directions. Everything the file says must be carried by what the daemon runs (the subset walk above), and every key the daemon runs that the file does NOT say must be one of Kea's own written-out defaults - otherwise a key deleted from the file (a hook library, one subnet's option, a client class) would read as agreement and the next `config-write` would destroy the deletion without a word. The set of defaults is the daemon's own answer, never a guess: row 12 sends a rich candidate (the job's file plus a global option, a client class, a reservation, a relay, an option and a `user-context` on a subnet, a shared network), reads `config-get`, and records every key path that appeared and was not sent (list indexes blanked, a renamed key walked under both names so an alias is never mistaken for a default). The recorded file is `jen/data/kea_defaults_<major.minor>.json`, keys only, one per Kea minor on the matrix, written from the compatibility artifact; the row FAILS when the daemon's answer differs from the recorded file, so a Kea release that adds a default is caught by the weekly run. The product asks the daemon for `version-get`, loads the vector of that minor, and the nearest LOWER minor of the same major when there is none; a daemon older than every vector, or one that did not answer `version-get`, gets the first direction only and the card says which version it was. D2 has no vector (it is not written over the API) and kea-dhcp6 has none yet (Q282: it is written over the API since 7.4.0-beta.3, but the vector only names a path in a sentence and decides nothing, so a kea-dhcp6 sentence names the first difference of the one-way walk and no path from a model of Kea's defaults). A key the file lacks is a default only when its VALUE is one too: an empty list, an object whose every child is a default, or - for the few lists Kea defaults to non-empty, such as `host-reservation-identifiers` - exactly the list the row recorded (`populated` in the vector), so a populated `option-data`, `reservations`, `relay` or `shared-networks` deleted from the file is a difference although its path is in the vector. A scalar is judged by its VALUE too (Q218 D1, found by the second pass: a scalar the operator DELETES from the file while the daemon runs another value - `t1-percent` 0.3 where Kea's default is 0.5 - read as agreement and a `config-write` put the line back): the vector carries `scalars`, the value the daemon wrote out for each scalar path, kept only when every recording that saw the path saw the same value, and a scalar is also a default when it equals the same-named key of an enclosing scope of the running configuration (a subnet's `valid-lifetime` is the global one - Kea inherits an omitted scalar, so a deletion that changes nothing loses nothing). A vector with no `scalars` (recorded before values were) keeps the path rule, and a hand `config-set` of a scalar default on the daemon side is still the digest check's to find (`api_daemon_differs`). When `version-get` does not answer, or no vector covers the minor, the reverse direction is skipped and the card says so. A file that cannot be read, or a daemon that did not answer, is not a difference in either direction (the write's own guards decide).

**Kea's written-out defaults for kea-dhcp6, and what else a hand-written kea-dhcp6 file comes back as (Q282, T12).** The vectors above were kea-dhcp4's only; `defaults_for(server, "dhcp6")` answered nothing, so `compare` named no path for a kea-dhcp6 file. Since 7.4.0-beta.3 `jen/data/kea_defaults6_<major.minor>.json` is the same recording for kea-dhcp6 (`kea_api_config.load_vector(version, directory, service)`: the family of a service is its own file names, and a service never reads the other's; the kea-dhcp4 files and their loading are exactly as they were, `tests/test_q282_defaults6.py` pins their hashes). The SOURCE is `tests/kea_compat/test_q282_defaults6.py::record`, one function that takes `ask(command, arguments)`, so the compatibility row asks the daemon over HTTP and the pass that made the files asked the unix socket of real daemons (3.0.5, 3.2.1, 3.3.4, a private network namespace); the row FAILS when a daemon's answer differs from the recorded file, and `tests/test_q282_defaults6.py` replays the recorded replies through `record` and the row's controls without a daemon. The real run also found three things the daemon does to a file a person wrote, each of which read as "the daemon runs another configuration" and so refused every write (`file_proof`'s third condition for L and every later `apply`'s guard): `server-id.identifier` is written in CAPITALS (`CASE_INSENSITIVE_PATHS`, that path of the section only); `comment` is moved into `user-context.comment` (`_comment_moved`: carried when the SAME object holds that text there); a pool that is exactly a prefix is reported as the prefix (`_same_pool`: the same first and last address of one family, at a `pools[].pool` only). Two derived values are not "keys a person deleted" in the reverse question: the `name` or `code` Kea adds to an option written by the other, and the `min-` and `max-` valid or preferred lifetime of an object while each equals the lifetime in force there. Not measured as a decision: `file_proof` never asks the reverse direction (the vector names the path of a difference, it decides nothing, Q219), so a key deleted from a file whose time is older than the daemon's load still reads as loaded; that is kea-dhcp4's behavior too and is left as it is.

**A lifetime edited over the API (Q282, T13; measured on real kea-dhcp4 and kea-dhcp6 of the three versions).** `config-get` writes `min-valid-lifetime` and `max-valid-lifetime` (kea-dhcp6 also the preferred ones) into each subnet, each equal to the lifetime, and `config-set` of a document whose lifetime ALONE changed is refused on 3.0.5, 3.2.1 and 3.3.4, kea-dhcp4 and kea-dhcp6 alike: `the value of (default) valid-lifetime (5000) is not between min-valid-lifetime (4000) and max-valid-lifetime (4000)`. Every edit of a subnet's lifetime over the API was therefore refused, in kea-dhcp4 on a stable release too; the file path never met it (a file Jen or a person wrote carries no bounds). `kea_config_edit._set_lifetime`, the one function `patch_subnet4` and `patch_subnet6` write a lifetime through, moves a `min-` and a `max-` bound of the SAME object with the lifetime when both equal the value it had before the edit, and leaves any other bound (an operator's own range, one bound alone) for Kea to judge. A new subnet block has no bounds and is accepted as it is. `tests/vectors/q282_lifetimes.json` holds the real documents and answers; `tests/kea_compat/test_q282_defaults6.py::_lifetime_row` is the row, with its control (the lifetime alone, refused).

**What `config-get` re-renders in a list of reservations (Q269, BR4).** Two more things Kea does to a hand-written file, measured on 3.0.5, 3.2.1 and 3.3.4 (reader D of the pass on 7.3.0-beta.4; compatibility rows `test_11` and `test_12`): `config-get` lists a reservation list in ascending order of the identifier's BYTES whatever the type and the file's order, and it re-spells the identifier (`client-id`, `circuit-id` and `flex-id` as plain hex in capitals, text in single quotes as its bytes; `hw-address` and `duid` in lower case with colons). The walk compared lists by position and strings byte for byte, so the file written in the spelling of ISC's own documentation was never "the daemon's configuration" and every write was refused, from 7.0.0 until Q269. `kea_api_config._walk` and `_lacks` now pair each of the file's entries with the daemon's entry for the same identifier (`_in_the_daemons_order`: the same key names and bytes, each once, the same set on both sides) and compare an identifier by its bytes (`_same_identifier`); the rest of a reservation is compared exactly, nothing under a `user-context` is touched, and a list that does not pair one to one is compared by position as before. BR5 (a lost `config-set` reply whose new reservation sorts first, which settled by position and never did), BR15 and BR16 are the same comparison.

**The investigation marker.** The `jen-investigation` marker is a `user-context` on the `kea-dhcp4` logger. It comes back from `config-get` equal to what was set, `config-write` puts it in the file, and the running daemon is at DEBUG with debuglevel 55 as the marker asked, which is the oracle INV-002 reads (row: test_07, 3.0.5 ✓ 3.2.1 ✓ 3.3.3 ✓). INV-001's requirement that the file carries the marker is therefore met by `config-write` after `config-set`; the host's own timer and its restore of the file are not replaced by this (not a row: the timer is the Kea host's, §3.3).

**Who may write the file, per image.** On ISC's three images the daemon runs as root (uid 0; the image has no `USER`, and the binary belongs to the `kea` account, uid 100, gid 101), so a runner-owned `0644` file bind-mounted into the container was written by the first `config-write` as it ships, and no `chown` was needed (row: test_03, 3.0.5 ✓ 3.2.1 ✓ 3.3.3 ✓; the account is in `binary-<version>.json`, test_binary_facts). That is the container's answer and not a package install's, where the unit runs the daemon as an unprivileged account. The extra row asks the question for that account (recorded, not asserted): a second daemon booted as uid 100 on a file it neither owns nor may write is refused with "Error during config-write: Unable to open file /etc/kea/kea-dhcp4.conf for writing"; after the grant (the row used `0664`; the helper's own grant is `0660`, because the file carries `lease-database.password` and nothing needs an `o` bit) - the daemon's group (gid 101) and group-write on the FILE, owner and directory untouched - the same call succeeds, and it writes the file IN PLACE (same inode), growing a 1,932-byte file to 4,769 bytes (Kea's own rendering of the configuration it runs) (row: test_91, 3.0.5 ✓ 3.2.1 ✓ 3.3.3 ✓). **What the helper will do (Q212, BB4):** `allow-config-write` changes the group and the group-write bit of the `-c` file only, because that is sufficient; the directory is never opened (row: test_91, 3.0.5 ✓ 3.2.1 ✓ 3.3.3 ✓). It is not yet shown on a systemd host with a distribution package, where the group's name differs (`_kea` on Debian and Ubuntu) and comes from the unit's `User=`; Q212/Q214's system rows prove that, and this section does not claim it.

**The control-socket directory.** A daemon refuses to start when the directory of its control socket is more permissive than 750: "socket path ... has more relaxed permissions than 750" (Q211 fixup 2c, run 41692752109; the second daemon of row 08). A fact for any operator who prepares a host by hand: the unix socket's directory is 750 or stricter.

**What `config-get` renames, and what containment knows (Q216, BF4 and BF8 o).** A hand-written file carries singular keys that `config-get` reports as lists - `hosts-database` as `hosts-databases` (row 08: 3.0.5 ✓ 3.2.1 ✓ 3.3.3 ✓) - so `kea_api_config._carries` carries a candidate's `{k: X}` by a running `{RENAMED_KEYS[k]: [X]}`: ONE table, whose source is row 11 (`test_11_what_config_get_renames`, which records which keys of the file are absent from `config-get` and which list key appeared in their place, per version; a row and the table that disagree are settled by the row). The singular `control-socket`: row 11 gave a file BOTH forms and the daemon refused it on every version - 3.0.5 and 3.2.1 with "duplicate control-sockets entries" (they read the singular as the plural's synonym), 3.3.3 with "unexpected keyword control-socket" (gone) - so the table keeps the entry for a lone singular on 3.0 and 3.2 and no daemon reports it on 3.3. The row also found a second class: `interfaces-config` keys `config-get` OMITS at their default (`service-sockets-require-all: false`, `service-sockets-max-retries: 0`, all three versions), which `OMITTED_AT_DEFAULT` carries by name and only at the default. (Q228, F1: a third, `dhcp-socket-type: "raw"`, which `config-get` reports only as `udp`. Rows 08 to 14 could not see it - the job's own file says `udp` - and the first real server to walk the Write mode card had it: a file the daemon had loaded read as "an edit the daemon never loaded". Row 15, `test_15_what_config_get_omits_at_its_default`, starts a daemon on a file that says `raw` and records what each version reports for it and for `outbound-interface`, `re-detect` and `service-sockets-retry-wait-time` at their defaults; a key is added to the table on that row's evidence or a daemon's own answer.) Containment has one more limit, and this section says it: the daemon writes 45 defaults out that a file omits, so a hand `config-set` that changes ONLY one of them is invisible to `file_in_daemon`; for a server with a `kea` revision on record the digest of the last configuration Jen recorded is asked FIRST (a file-path write onto an `api` server whose daemon differs names both digests - investigation logging's own write is the exception, by design: the toggle must always be able to take the marker out and the host's deadline never waits on a compare, so a stranger's change the file lacked is not carried by the file after a toggle, and the toggle's result line says so), and containment is the fallback for a server with none - where this limit stands.

**Where the file and the daemon differ (Q217, BG3 b).** `kea_api_config._walk` is the ONE walk: it answers whether the daemon's configuration carries everything the file says and, when it does not, the FIRST path where it does not (`Dhcp4.subnet4[2].pools[0].pool`), built as the walk descends. `_carries` is its negation and `file_in_daemon` is `_carries` over the service section, so "is it carried?" and "where does it differ?" cannot disagree; the probe stores the sentence (`agree_at`: "at <path>: the file says <a>, the daemon <b>", each leaf cut to 60 characters, a container shown only as its size, and no value at all when any segment of the path names a secret), the Plan's unloaded-edit line and `api_daemon_differs` print the same, and the card shows it. A key Kea renames is descended into, so a difference under `hosts-databases[0].password` is named at that path and never as the whole object.

**Where `config-write` may write.** Outside the `-c` file's directory it is refused on every version, and nothing is created: "not allowed to write config into /tmp/jen-x.conf: file /tmp/jen-x.conf must be in the same directory as the config file (/etc/kea/kea-dhcp4.conf)" (row: test_05, 3.0.5 ✓ 3.2.1 ✓ 3.3.3 ✓). A SIBLING name in the same directory is allowed by Kea itself (a root daemon wrote `/etc/kea/jen-candidate.conf`), but an unprivileged daemon holding only the file grant is refused ("Unable to open file /etc/kea/jen-candidate.conf for writing"), because it cannot create a file in a directory it may not write (row: test_05 and test_91, 3.0.5 ✓ 3.2.1 ✓ 3.3.3 ✓). **The design therefore does not stage a candidate beside the file:** validation is `config-test` over the API, and the live file is written once, in place, by `config-write` (row: test_91, 3.0.5 ✓ 3.2.1 ✓ 3.3.3 ✓).

**The settlement asks the file first (Q218, BH1; CFG-005).** `config-write` renders the daemon's configuration over the file on its host, so it destroys whatever the file carries that the daemon never loaded - an operator's hand edit. Q216 built a guard for exactly that hazard (`kea_changeset._unloaded_edit`, asked at the Plan) and the review of 7.0.0-beta.3 executed the world where it is asked one step too late: a live `pending` row (a process died between `config-set` and the verify) is settled by the Plan's `pending_block` - a `config-write` - BEFORE `_unloaded_edit` is asked, so the question was put to a file already replaced and the set went on over a destroyed edit, reporting success. The fix is at the SENDER, not in the order: `kea_api_config.write_file(server, service, *, before, discard=False, running=None)` is the one function outside `apply` step (6) that sends `config-write`, and `_ask_the_file` runs first - on a server with an SSH host it READS the file (capturing: an edit is an `external` row in Config history before it can be lost) and compares it, both directions with the daemon's defaults vector, with `before` (the configuration the daemon ran when the change was built) or with `running` (what it runs now: a file that IS the daemon's configuration loses nothing to its rendering). A difference is `{"ok": False, "code": "unloaded-edit"}` with the path and NOTHING sent, unless `discard` - which only `_to_api` and `_to_file` pass, only when `discard_file_edit` was given on THIS act and the facts called for it. A file that cannot be read is never overwritten, and a caller with no `before` and no `running` is refused (`before=None` is for a server with no SSH host, where there is no file to ask); `tests/test_kea_api_config.py::TestTheModuleIsTheOneSender` walks the tree for every caller and for the one `_cmd(..., "config-write")`. What `before` is, per caller: `apply` step (6) - the Plan's read (a rollback: the configuration the daemon runs at that moment, because its own `before_cfg` is the candidate Jen built and carries no written-out defaults for what it added), and a refusal there, after `config-set` landed, is `unverified` with the sentence and the pending row STAYS; `_to_api` and `_to_file` - the daemon's running configuration (at a switch the file and the daemon are meant to be one); a settlement of a live pending row - the newest SETTLED `kea` revision whose digest is the row's before digest (`config_revisions.by_digest`: a `pending` or `damaged` row is excluded), or what the daemon runs now. With no revision on record and a file that is not what the daemon runs, the settlement says "the file cannot be proved against the state before the change - tick the box beside Settle it now to keep what the daemon runs, or restart Kea on <host> to run the file instead", the row stays, and nothing is overwritten: fail closed. Two limits are stated. When the file carries the change AND an edit, the path printed is the first difference from the state before (the change's own path), not the edit's; the refusal stands. And the file question costs one more helper read per change over the API on a server with SSH (the Plan's `_unloaded_edit`, the sender's, step (8)'s verify): a change set is not a hot path. A server already in Live API that records a consent renders nothing: `config-write` goes out only when the file carries an edit and the operator said to discard it, and the line says so ("consent recorded for Live API, and the file's edit was discarded (Config history #N)"). *Settle it now* is the same branch and asks the same question; the card prints what the settlement waits on above the button (`kea_api_config.pending_note`, a read: nothing sent, nothing captured).

**The file is proved by the daemon's own clock, not by a model of its defaults (Q219, BI1; CFG-004, CFG-005).** For three betas the question every `config-write` asks - "does the file I am about to replace carry anything the daemon has not loaded?" - was answered by COMPARING the file with `config-get` and excusing what Kea writes out on its own: a model of Kea inside Jen. Each pass found the next thing the model did not know - the compare ran one way (AB6), a recording could not know the keys every configuration sends (AC10), a recorded value is the recording's own enclosing scope (AD1: a subnet's `valid-lifetime` 3600 under a global 7200, deleted from the file, read as a default and the next `config-write` put the line back), and a DERIVED value (`option-data[].code`, 6 recorded, 3 run) refused a hand-authored file that was loaded and fine (AD20). A recording is one configuration's answer; it cannot tell a built-in default from an inherited one from a derived one, and it never will. The decision therefore moved to facts the host and the daemon give themselves: when the file was written (its mtime, on the host's clock), when the daemon last committed a configuration (`status-get`'s `reload`, Kea's own `getLastCommitTime`, read over the control socket by `jen-kea-helper`'s `config-loaded`, build 22), what Jen itself last rendered (a `raw` row of source `rendering`), and what the Plan proved (the file's sha256 before any `config-set`). `kea_api_config.file_proof` is the ONE definition, and the first that holds decides: **(R)** the file's sha256 is the newest `rendering` row's - the file Kea itself wrote after a change over the API (a file Jen wrote over SSH is `jen`/`rollback`/`restore`, never a rendering: a restart that failed and a revert that failed would otherwise bless an old daemon's file); **(P)** it is byte for byte the file the Plan proved (`planned_sha`); **(L)** `mtime <= now - reload` AND the file is in the daemon one way (a reload that did not take is not a load) AND no change of Jen's is pending (then the daemon's last commit is Jen's own `config-set` and the time proves nothing). None of them is a refusal that prints BOTH times and, best effort, a path. The comparison with the defaults vector survives for that one job - naming a path in the sentence - and decides nothing: the world tests run with the shipped vector, with none and with `is_default` answering True for everything, and every verdict and every write count is the same. The three limits a recording has are therefore stated, not patched: **built-in** (a key every recorded configuration sends can never be learned as a default), **inherited** (a scalar's value depends on the scope above it - `is_default` lets the nearest enclosing running scope decide a key it carries, and the recorder drops a container-level scalar whose key exists at an enclosing level of its own recording) and **derived** (a value computed from another key). The helper reads the clock fail-closed as far as it can: `now` is read BEFORE the daemon is asked and `mtime` rounds UP - but `reload` is whole seconds, so the sub-second limit below runs up to about a second AFTER the commit. A control-socket credential file is read only when the daemon could read it itself (the config is not validated with `-t`), and a `status-get` answer that is not an integer `result` 0 with a plausible `reload` is no clock. A host below build 22 has no clock: only (R) and (P) can hold, and the card says "press Update helper". Named limits, each executed to its consequence: **one writer per daemon** - a `config-set` by something that is not Jen after a hand edit makes (L) true of an unloaded edit (the supported configuration is one Jen per daemon, as for the digest guard); **sub-second** - an edit within about a second after the commit passes (L), asserted by a test so the day it is closed the test says so; executed to its consequence: the next `config-write` replaces that edit, and the capturing read has already put it in Config history as an `external` row, so what is lost is its effect on the file, not the edit; **a `touch`** moves the mtime and refuses a file that is the daemon's (fail-closed: the operator reloads or discards). The Plan proves BEFORE any `config-set` (`kea_changeset._unloaded_edit`), the proof's sha rides in the pending row (`kea_config_revisions.file_sha256`, migration 38) and step (6) checks the file is still that one; a settlement writes only over the row's file, and a row an earlier release wrote (no sha) is refused with "restart Kea there to load the file as it stands, then Settle it now". A caller with no Plan (a restore, an import) proves the file itself before it sends anything. At most one `pending` row exists per server and service, and the STORE keeps it so (`record` answers None for a second); a restore over a live one asks for the settlement first and over a stale one - the daemon runs neither state, the change never reached it, the body is damaged - supersedes it, as it always did. Step (8) asks `file_in_daemon` one way of Kea's own rendering. The facts that make the proof sound are proved on real Kea, per version, by compat row 13 (`test_13_the_daemons_own_load_time`): `status-get` carries `pid`, `uptime` and `reload`; after a fresh start `reload == uptime`; `config-set` resets `reload`; `config-reload` resets `reload`; Kea's own `config-write` leaves the file's mtime later than `now - reload` (so Jen's own cycle is a rendering, never a load); a hand edit with no reload is newer than the load; a hand edit then `config-reload` is older than the load and in `config-get`; and a `config-reload` of a file with a syntax error does not reset `reload` and the old configuration keeps serving. A fact that fails on a leg stops the release; the proof rests on three of them (the two resets and the failed reload). System scenarios 24 and 25 run the whole sequence against a real daemon, a real helper and a real sshd. **A third producer of a stale clock, named (Q221, AE5):** a file PLACED with an old mtime - `cp -p`, `rsync --times`, an editor or a restore that keeps timestamps - can read as written before the daemon's last load while it differs from the daemon by a deleted key, which (L)'s one-way check does not see; the consequence is the sub-second one (the next `config-write` replaces it, and the capturing read has put it in Config history first). The helper's `config-loaded` also reads the file without the lock `apply-config` holds: a one-round-trip window inside the same limit.

**The record of a change is a precondition (Q218, BH2; CFG-006).** The `pending` revision is written BEFORE `config-set` and is the one record of what the daemon may be running, so: a record that cannot be written stops the change with nothing sent (`unreadable`, the same code as a store that cannot be read - the operator's action is the same); a record that cannot be finished at step (9) is `unverified`, not `ok`, and the row is NOT discarded (the next change or *Settle it now* finishes it - since Q283 after Kea accepted the daemon's configuration sent again - and the settlement's file question is satisfied because the file is what runs); a settlement whose `finish` answers False is not settled. The retention prune never deletes a `pending` or `damaged` row and does not count one among the rows kept, and `latest_of_kind` and `by_digest` never return one: a damaged row keeps the BEFORE digest, so a reader that took it for the last known state would compare the daemon with a configuration it left. A pending record whose service section is no object (a list, a string, a number, a boolean) is damaged, like any body that is not a configuration.

**The write gate is a read; the file is judged in the write path (Q221; CFG-007).** `kea_api_config.probe_gate` is what every page derives the Live API badge from (`capabilities.config_inputs`, `capabilities.write_gate_for`, the Write mode card), so it is a settings read and pure rules: it never asks Kea or a host and never writes the stored result. 7.0.0-beta.5 had put the live proof inside it (Q219 E1: a hand edit the operator had restarted Kea over kept the gate closed on the fact stored before the restart), and a page a viewer can load then made an SSH read and a `config-get` per server and rewrote the stored result. The re-read belongs to the write path: `refresh_if_stale` - asked before the gate by the change set's Plan and by `apply` - re-reads facts older than a day AND a stored `agree` of False, with one `at` for every fact it stores. What a page shows is therefore the stored result as of its `at` - Health's row says so in words ("at each server's last check; the file on the host is proved again before every change") - and the file itself is judged in one place, live, by `file_proof`, before every `config-write`. The named limit: between two checks a page can show a gate open while a change would be refused (a hand edit since the check); the change is then refused by the live proof with its own sentence and both times, and the stored result is never rewritten piecemeal - it is one snapshot with one time. **Q222 (AG5, AG6):** a stored time ahead of the clock (the clock was wrong when the check was stored) is not a fresh check - the gate closes with its own sentence and the write path re-reads it like an old one - and one change re-reads once: the Plan's `refresh_if_stale` is the change's, and `apply(refreshed=True)` is the Plan's word, so a caller with no Plan still re-reads. While a file stays unloaded every change re-reads, by design: the question is whether a restart happened since the last change, and only the host can answer it.

**The way out a refusal names is one a control offers (Q221, AE11).** A change that died between `config-set` and `config-write`, followed by a hand edit of the file, used to leave every control refusing: *Settle it now* named the card's discard, and the card's discard is the switch, which refuses while a change is unsettled. The two real ways out are both offered now. Restarting Kea loads the file and drops the change. Ticking the box beside *Settle it now* (`discard_file_edit`, read by the settle route and passed to `settle_pending(discard=True)` and to no caller of `pending_block`) keeps the change: the capturing read puts the file's edit in Config history, then the daemon's configuration is written over it. A file that cannot be read is still never overwritten, with or without the box. **Q222 (AG3, AG7):** the box reaches the sender for a pending row that carries no planned file (one written before 7.0.0-beta.5): the file is judged by `_ask_the_file` like any settlement's, a `none` is captured and then written over, a file that cannot be read never is. And the switch-to-File refusal names the box only when the card renders it (a readiness result is stored); before that it names the readiness check.

**What a consent covers, who reads the gate, and the exported layer (Q218, BH3-BH6).** *Consents.* `kea_transport_switch._to_api` records `consents ∩ consents_called_for(fresh facts)` - the one table - never every name the form sent: the three mode panels share one form, so every checkbox of a panel that is not the selected radio's is `disabled` (the card's script toggles them with the radio), and a stray that gets through anyway is dropped and named in the result's `ignored` list, which the audit row prints ("ignored: ..."); the audit row's `consents:` is what was recorded (or, for File over SSH, used), not the submitted set. A consent of any kind is given for the readiness check whose time the form carries (`probe_at`), whatever the target. A stored result with no `bound` names no endpoint: the gate and the refresh treat it as one that must be checked again, and a readiness check run on a Kea carries no consent across from a result that named none. `LEGACY_CONSENTS` stays two - `consent_rendering` and `confirm_no_include` - because a beta.1 consent on a server with no SSH host covered the structural confirmation by construction (nothing can acquire an include Jen could see); `tests/test_kea_consent.py::TestAConsentWithoutTheFactsOnThePageIsNotGiven` pins both, with a no-SSH row. *Readers.* The gate's own sentences name the daemon's unix account, a file's mode, an include's path and whether a named endpoint has authentication: they are a superadmin's, on the card and on the Servers page (`capabilities.transport_why_for`); an admin or a viewer reads the mode's sentence and, when the gate is closed, that a change will stop until a superadmin has read the card. The ", unauthenticated" suffix and Kea's own refusal text are an admin's: the first names a property of an endpoint whose address the page already shows them, the second is the failure of a change an admin may make. The change set's refusal lines, flashed to the actor, name what stopped THEIR change and are unchanged. The Write mode row is one macro (`templates/_write_mode_badge.html`) called by the single-server table and by every multi-server card, so a fleet of two or three is told how changes reach each server. *The vector.* `compat row 12` records the daemon's written-out defaults from THREE configurations - the job's bare file, a rich candidate and a minimal one (the least Kea 3.x boots with: eight top-level keys are omitted) - and their union is the vector; the row's facts carry `defaults_eight_keys`, which of `control-sockets`, `hooks-libraries`, `hosts-database`, `interfaces-config`, `lease-database`, `loggers`, `subnet4` and `valid-lifetime` the daemon writes out when omitted. The structural limit that remains: a key every recorded configuration sends cannot be known to be a default. A difference of KIND is named at the parent and prints a container's shape and a scalar's type only; one singular `hosts-database` against two backends on the daemon is named by its count; a vector whose shape is not `paths: [str]`, `populated: {str: list}` asks nothing. A bare `key` or a plural `passwords` is not a key Kea defines for a secret value (LEAK-001's rule stands). *The exported layer.* `servers.json` in a support bundle carries, per server, `config_transport`, `write_mode` and the stored readiness facts that are flags and strings (`at`, `bound`, `config_api`, `auth`, `tls`, `agree`, `agree_at`, `include`, `include_unavailable`, `write`, `consents`, `consented_at`, `refused`, `defaults`) - never a configuration body and never a value under a secret key. With it Q154's six layers for "the file is the daemon's configuration" are all six: live (the daemon), persisted (the file and Config history), derived (the compare, the card and the badge), delivered (the change set's result lines), restored (Config history, and the settlement of a pending change), exported (the support bundle). An import reads, validates and applies on `kea_changeset.first_write_target`, the first server whose write mode is not Read-only - never `KEA_SERVERS[0]` - and a preview over a fleet with no write target answers `all_passed: false` with one row that says why.

**Concurrency: compare, then set.** Kea has no compare-and-set. Two reads with no change between them give one digest, a second client's `config-set` moves it, and a stale `config-set` (built from the read before the second client's change) is ACCEPTED by the daemon, which puts the older configuration back with the older digest (row: test_06, 3.0.5 ✓ 3.2.1 ✓ 3.3.3 ✓). The guard is therefore Jen's: `config-hash-get`, compare with the digest read with the configuration, then `config-set`; the window is the two round trips, 25 to 35 ms for a `config-set` on a CI runner, and the loser is the writer whose digest check fails or whose `config-get` afterward shows a digest it did not produce (row: test_06, 3.0.5 ✓ 3.2.1 ✓ 3.3.3 ✓). A window that small is not zero, and the section does not say it is. **Every `config-set` Jen sends has that window and no wider one (Q284; CFG-009).** From Q283 a `config-set` nobody answered is sent a second time, and a first attempt can hold the whole 15 s wait: for one release the second attempt went out with no question between, so the window was 15 s and more, and a settlement's own set had no compare at all. Now `_set_until_answered` takes the digest its caller compared and asks `config-hash-get` before every attempt after the first: equal, the document is sent again; different or unanswered, nothing more is sent, nothing is written to the file and the record of the change stays (`unverified`: the first attempt may have arrived, or somebody else changed the daemon, and a digest cannot say which). A settlement reads `config-get` and its digest in one reply and asks the digest again immediately before its set (`_set_if_unchanged`); the undo reads the digest before its first attempt. What remains open is one request wide, everywhere, and the operator's page says so (`docs/troubleshooting.md`, "What Settle it now does").

**One lost reply (Q285, CFG-011).** A `config-set` nobody answered whose second attempt is withheld because the digest moved is, most of the time, a set that arrived. Q284 ended it `unverified`, and in a change set that counted as a failed target: the servers already changed were rolled back and this one kept the change, a pair on two configurations after one lost answer (the pass on Q284, HJ, on real daemons). Now `_ask_where_the_change_shows` reads the daemon (a read that gets no answer is asked again, `READ_ATTEMPTS`, 3, as are every digest question and verifying read of the change path: Q286, JO); when `_is_the_change` is True (the equality of CFG-010, nothing less) it sends the daemon the document it shows through `_set_if_unchanged`, inside the change lock this request already holds, and `apply` goes on with Kea's answer to that set as with any answered set. That is a settlement done at once and by the same code path; it never sends over a document that is not the change, and anything else ends `unverified` as before. The change set names such a target NOT PROVED with Settle it now as the action (`kea_changeset._not_proved_line`); the by-hand line for a failed rollback stays for a file target and for an api target Kea refused. (Q288, LZ: which targets read NOT PROVED is decided by the pending record, not by the step that got no answer: every result that leaves the record behind carries `record_stays`, and one that left the file as it was carries `file_untouched`; a target nothing was sent to is not listed as needing hands.) Two reads the equality had wrong are corrected with it: a shared network's subnets are matched by `id`, since Kea reports them sorted and Jen appends (`_same_by_identity`), and a key of a subnet inside a network is read against the defaults recorded for a top-level subnet (`_vector_path`). A restore refused before anything is sent puts the record it superseded back to pending (`_as_it_was`). Not built, registered: the later settlement of a restore that did not take, and the two seconds in which both members of a pair are pending.

**The order Kea returns (Q288, MR).** `config-get` does not return every list in the order `config-set` sent it. Measured on 3.0.5, 3.2.1 and 3.3.4, both daemons: subnets by `id`, shared networks by name, address pools and delegated-prefix pools by the range they name, reservations by identifier, `option-data` and `option-def` grouped by space with the order inside a space kept, `interfaces`, and kea-dhcp6's `relay-supplied-options`; client classes, hooks, loggers and relay addresses come back as sent. `_in_the_daemons_order` matches those lists by the thing each entry names before the equality of CFG-010 compares them, and `tests/vectors/q288_c_order.json` is the daemons' own replies.

**A hand-written file.** `config-write` renders Kea's own JSON: the file holds the single object `Dhcp4`, and a 1,932-byte file became 4,769 bytes, Kea's own rendering of the configuration it runs (row: test_03 and test_91, 3.0.5 ✓ 3.2.1 ✓ 3.3.3 ✓). The ARM says the same of comments and key order; the compatibility file had neither, so no row shows them lost, and the readiness probe says so before the first change on a host whose file Jen did not author (not a row: the ARM, `kea.readthedocs.io/en/kea-3.0.5/arm/ctrl-channel.html`).

**What the API cannot do.** Log tails and Trace, the investigation timer and the marker's file on the host, TLS material, the direct-socket setup (a change to `control-sockets` is not made over the socket it changes), a package install and the helper's own update stay on the helper; nothing in the rows removes one (not a row: none of them is a daemon command).

**Why not the configuration backend.** Kea 3.0 made most hook libraries open source, and the table of hooks in the 3.0.5 ARM lists `cb_cmds` (the `remote-*` commands that WRITE the backend) and RBAC as available to "ISC support customers" only, while the MySQL backend library is "Kea open source" (`https://kea.readthedocs.io/en/kea-3.0.5/arm/hooks.html`; ISC's knowledge base, "Things to be aware of when upgrading to Kea 3.0.0", `https://kb.isc.org/docs/things-to-be-aware-of-when-upgrading-to-kea-300`: the Role-Based Access Control and Configuration Backend hooks "remain commercially licensed"). Writing the backend without `cb_cmds` means inserting into ISC's internal `dhcp4_*` tables and their audit-revision procedures, which Jen does not do (CLAUDE.md, "Databases"); the daemon's own API has the properties the backend was wanted for - no SSH for configuration, no restart, Kea itself the validator, the old configuration kept on failure - on every Kea an operator can download (row: test_02 and test_04, 3.0.5 ✓ 3.2.1 ✓ 3.3.3 ✓).

### 3.18 Leases read from Kea itself (7.3.0-beta.2, Q265; written from measurements on real kea-dhcp4 3.0.5 and 3.2.1)

Through 7.3.0-beta.1 Jen read Kea's leases from Kea's MySQL database only. 7.3.0 lets it read them from Kea itself, through the `lease_cmds` hook library, so that a Kea whose leases are in a memfile or in PostgreSQL can be managed. This section is the record of what that read is, what it rests on, and what it costs. Every figure was measured on the project's test machine (4 CPUs, loopback, Jen's own request shape: one HTTP POST a command, the whole body parsed); none is taken from a document.

**One door, two engines.** Every read of Kea's leases goes through `jen/services/kea_store`. Which engine answers is a function of `jen.config` alone (`[kea_db]`: a host, and the switches `leases` and `reservations`), never of a reply of Kea's: the same file gives the same answer with Kea down. `sql_engine.py` holds the statements over Kea's database, each as it was. `api_engine.py` asks Kea. Each lease function has the same name and arguments in both and answers rows of one shape, so no page, API route or background job knows which answered. Since 7.3.0-beta.2 the setup wizard, Databases, Connections and the card under Settings, Kea set the switches; an install with no Kea database reads no reservations (its Reservations pages say so); and release and delete stale go through `lease4-del` on the API engine. (This paragraph said, until 7.3.0-beta.3, that the engine was reached by hand only and refused lease writes: that was 7.3.0-beta.2's first step, not its release.)

**What a lease is, as Kea answers it.** `ip-address`, `hw-address`, `hostname`, `subnet-id`, `valid-lft`, `cltt`, `state`, and `client-id` and `user-context` only when set. There is no `expire`: a lease ends at `cltt + valid-lft`. Kea stores a hostname in lower case. A lease that never expires has `valid-lft` 4294967295; in Kea's MySQL row its `expire` is the moment it was renewed, so the database predicate reads it as past its end, and Kea's own answer does not. The states are 0 (default), 1 (declined), 2 (expired and reclaimed), 3 (released); 3.2.1 adds 4 (registered).

**"Current" is judged on Jen's clock.** A lease that is past its end is still returned in state 0, with every field, until Kea's reclaim timer runs; nothing in the reply says it is over. So a current lease is `state == 0 and cltt + valid-lft > now` (`kea_store.is_active`), the Python spelling of the database predicate. After the reclaim the lease is returned in state 2 with its hostname emptied and its `user-context` removed, for one hour after its own end (Kea's default `hold-reclaimed-time`), across a restart and a lease file cleanup. A declined lease whose time passes is deleted, never reclaimed. Kea's own counter (`stat-lease4-get`) counts a lease that is over and not yet reclaimed as assigned, so Jen does not count with it.

**The read is a walk in pages of 1,000, and that number is a safety property.** Kea has no sort, no search and no count by state, so a list or a count needs every lease. Jen reads them with `lease4-get-page` at a limit of 1,000, from one function (`api_engine._walk_every_lease`), and sends `lease4-get-all` from nowhere (the registry's KEASTORE-003). Two measurements decide this:

- *Kea answers no DHCP packet while a lease command runs.* With 200 new clients a second, a loop that walked every lease in pages of 1,000 without a pause dropped no packet, at 50,000 and at 200,000 leases and at 1,000 clients a second; the longest delay of an answer was 17 to 28 ms. `lease4-get-all` asked once every five seconds dropped 321 of 5,999 DISCOVERs at 50,000 leases and 1,403 at 200,000. Pages of 2,000 dropped packets at 1,000 clients a second, and pages of 5,000 at 200.
- *A larger page is not a faster walk.* A page of 1,000 takes 10 ms at every store size and at every position in the store; 2,000 takes 30 to 37 ms and 5,000 takes 175 to 192 ms. The whole store: 0.14 s at 10,000 leases, 0.6 s at 50,000, 2.3 s at 200,000, the same on 3.0.5 and 3.2.1. On a memfile store a limit of 100,000 took 25 s at 50,000 leases, and a limit of a million stopped the daemon answering until it was killed.

Through a Control Agent (3.0 only; 3.2 has none) a page of 1,000 takes 59 ms, so the walk is six times as long, and `lease4-get-all` at 200,000 leases does not answer inside Jen's 10 second wait at all. The pages came back in ascending address order with no address repeated or missing in every run, also while leases were being added.

**One reading, kept for ten seconds.** The API engine keeps one reading of every lease in the process (`snapshot.LeaseSnapshot`; Jen runs one worker). A page is answered from a reading at most ten seconds old; the alert loop asks for a fresh one once a cycle, which is the read that keeps it young. One walk runs at a time and the callers that arrive during it share it. A walk that fails is not kept, is not served, and is an error to the caller that needed it, never an empty answer (KEASTORE-005): the alert loop must never read "every device is gone" from a Kea that did not answer. One client's or one address's leases are not read from the reading: they are asked by key (`lease4-get`, `lease4-get-by-hw-address`, `lease4-get-by-hostname`), under a millisecond each, so a sign-in or an Investigate page never starts a walk.

**What it costs Jen.** A lease held in the reading is about 620 bytes on Python 3.12 and 705 on 3.10, with its indexes: 30 MB at 50,000 leases, 118 to 135 MB at 200,000. Building it from Kea's pages takes a quarter of a second at 50,000 and one second at 200,000; one pass over it (a count per subnet) takes 7 ms and 27 ms. The supported size for 7.3.0 stays 50,000 leases; nothing was found that breaks above it, and nothing above 200,000 was measured.

**Kea 3.2 and the control socket.** kea-dhcp4 3.2.1 does not start with an HTTP control socket that has no authentication ("Unsecured HTTP control channel"); 3.0.5 does. 3.2.1 has `lease4-get-by-state`; 3.0.5 answers it "command not supported". Jen does not use it: it is not on every supported version, it has no paging, and at 200,000 leases it costs what `lease4-get-all` costs.

**One connection a thread (KEASTORE-009).** Putting every statement behind the door in 7.3.0-beta.1 made each door function open its own connection to Kea's database, and five routes called such a function while they held one. Each such request took two of the pool's ten connections; ten of them at one slow moment took all ten and each waited for an eleventh for ever, so every page that reads Kea, the REST API and the alert loop stopped until Jen was restarted (measured with ten bulk releases while the reservation table was locked for four seconds; it needs `[server] threads` of 10 or more, and the default is 8). Since 7.3.0-beta.2 a thread that is inside `kea_db()` is handed the connection it already holds, so a request runs on one connection however its reads are written, as it did through 7.2.2; and a wait for any of Jen's three pools ends after 20 seconds with an ordinary connection failure. Jen's own pool is deliberately not shared this way: an audit row written inside a block commits on a connection of its own and survives the block's rollback.

**IPv6 leases (Q276, 7.4.0; KEASTORE-029).** The same door and the same two engines, with a switch of their own: `kea_store.engine6()` is `lease6` in `[kea6_db]` where that section names a host and does not say `leases = no` (`[kea_db] leases` when not written and `[kea6_db]` has no `host` line: a section that names its own database answers for itself, `model.holds6`), else kea-dhcp6 itself through `jen/services/kea_store/api_engine6.py`, the only module that sends a `lease6-` command. It walks `lease6-get-page` in pages of 1,000 into one reading kept ten seconds (50,008 leases were read in about a second in the measurements of the plan) and never sends `lease6-get-all`; one address is asked by key, as an address and then as a delegated prefix, because Kea finds a prefix only when the command names its type, and a release sends that type. Both engines return the rows `kea_store/lease6.py` describes, and `tests/test_q276_engine.py` reads one seeded table through both and holds every query, scope, sort and page equal. The caller's scope is a `Scope` of IPv6 subnet ids (`access.scope6_for_user()`) and is applied in the statement or in the walk of the read. Two readers ask with `Scope.ALL` and judge each row's subnet against the caller's own afterward, by the door's own design: the release routes (`lease6_to_release` refuses any other scope) and the Investigation page (`client_subject.load_leases6`, `authorize`). The server is the one IPv4 is read from, and Jen never chooses it by kea-dhcp6's own HA state; that state is asked, shown and alerted on from 7.4.0 (section 3.20, Q282). IPv6 reservations are the next paragraph's: they are read from kea-dhcp6 too, and no gate of KEASTORE-028 stands between them and an install with no IPv6 database.

**IPv6 reservations (Q277, 7.4.0; KEASTORE-030).** The same door again, as the IPv4 reservations of Q267 to Q270 are: `kea_store/host6.py` reads rows of one shape from kea-dhcp6's `config-get` (the file's, always), from `reservation-get-page` (a hosts database Jen asks kea-dhcp6 for; the walk starts at the first database, `source-index` 1, because the command ignores `operation-target` and would give the file's rows first) and from the tables `hosts` and `ipv6_reservations` (`[kea6_db]`, where `kea_store.engine6_hosts()` says so from `jen.config` alone). `kea_store/host6_writes.py` is the only sender of a reservation WRITE command (and of `reservation-get`, one reservation) to dhcp6; `host6.py` alone sends `reservation-get-page`, the read of a hosts database, and `tests/_reservation_senders.py` holds both from the syntax of every module (Q278, BZ8: a `service=` keyword and `-get-page` / `-get-all` are caught as the positional spelling is): a database write carries `operation-target: database`, a file write is one `kea_changeset.apply_change("dhcp6", ...)` over the pure edits `kea_config_edit.add_reservations6`, `replace_reservation6` and `delete_reservations6`. kea-dhcp6 has its OWN write mode (`kea_changeset._transport(server, "dhcp6")`, Q282): an install whose kea-dhcp4 is on Live API still writes kea-dhcp6's file over SSH until a superadmin switches kea-dhcp6 too, a server whose kea-dhcp6 is on Live API takes the change over the API with no restart, and with neither an SSH host nor Live API a file reservation can be read and not changed. The six layers: live (`reservations6`, `reservation6_page`), persisted (Kea's own stores; Jen keeps only the note, by a key that carries the family, migration 44), derived (the Reserved figure of the cards, `/metrics`, the history snapshot's two reserved columns, the Reserved filter of the Leases list: one read each, and since Q278 a read that has not the file's part is `Not read.`, never the table's lower number: they ask `complete=True`; the filter and the mark look only in the lease's own subnet, so a client whose only reservation is kea-dhcp6's global one, subnet 0, is neither marked nor matched by it), delivered (the pages, the CSV export), restored (Jen's backup restores Kea's tables as before; a file reservation is in Config history), exported (the CSV export reads `whole=True` and refuses when the file's part cannot be read).

**What is not proven here.** An HA pair (which server to ask, and whether both hold the same leases); a PostgreSQL lease store behind these commands at this scale; Kea 3.3; TLS on the control socket; reads from another machine than Kea's. Each is named in the release notes of the step that depends on it.


**Lease writes (Q266).** One command changes Kea's leases: `lease4-del`, sent from one function to the active server. Release deletes the lease on both engines; on Kea's database it is a `DELETE` of the row, where it was an `UPDATE` to state 1 (Kea's DECLINED) through 7.3.0-beta.1. Kea answers 0 (deleted) or 3 (no lease there), and neither is a fault. There is no transaction over Kea's API: "delete stale" is one command a lease, what was deleted before a fault stands, and the fault carries the count (`StoreUnavailable.done`). Jen's reading is forgotten after every write. A pair of Kea servers that share no lease store is not handled yet: the command reaches the active server only.

**An install with no Kea database (Q266).** With `[kea_db] host` blank both halves resolve to "Kea itself". Leases are read through the API engine. Reservations are not read in this release: a route that IS the reservations answers the store's sentence before it does anything, and a caller that reads reservations beside leases holds `no_database.NoReservations`, on which every statement that only reads the reservation tables answers what an empty table answers and nothing else can be run. Reservations in Kea's configuration file are unseen there exactly as they are unseen on an install with a database; reading them is the reservation half of this work.

**What Kea says is a test, not a choice (Q266).** `kea_store/facts.py` reads the type of Kea's `lease-database` and of each hosts database, and the hook libraries, from `config-get`; nothing else of those sections is kept, because they carry the database's password. It is used for the Health check and the card under Settings, Kea; for the two `[kea_db]` switches an operator's own save of a database writes; and as the test of a superadmin's change of where leases are read (`facts.change_leases`), which writes nothing when the place asked for does not answer. `kea_store.engine()` never reads it.

**Adding the hook (Q266, measured on kea-dhcp4 3.0.5 from ISC's packages).** `kea-dhcp4 -t` refuses a `hooks-libraries` entry whose file is missing (exit 1, "hooks libraries failed to validate") and one outside Kea's own hooks directory ("invalid path specified ... supported path is ..."), and accepts a bare file name. So Jen writes `{"library": "libdhcp_lease_cmds.so"}` and holds no path per distribution. The change goes over the file path only: a change to the hook libraries is never sent over the API (`kea_api_config._api_only_guard`), and Kea's own test of the file is what refuses a library that is not installed. Not measured: Kea 3.2 and 3.3, and whether the running daemon loads a bare name as its test accepts it; a compatibility row holds the second.

### 3.19 Reservations wherever Kea keeps them (7.3.0-beta.4, Q268; written from measurements on real kea-dhcp4 3.0.5)

Kea reads reservations from two places at once: its configuration file (`Dhcp4.reservations` for its global ones, and each subnet's own
`reservations`) and a hosts database, when its configuration names one. Until 7.3.0-beta.4 Jen read the second only, and only from MySQL.

**One shape, three sources.** `jen/services/kea_store/host_set.py` reads every reservation as a row of one shape: the configuration
file's from `config-get` (kept ten seconds), a hosts database's from Kea itself (`reservation-get-page` in pages of 1,000), and, where
`[kea_db]` holds Kea's reservations AND the configuration file holds some too, the `hosts` table read whole. `host_rows.HostRows` is
the door's named reservation statements (`sql_engine.Statements`) written a second time over those rows, so no reader of reservations
knows where Kea keeps one. On an install whose every reservation is a row of Kea's MySQL database, the table's own SQL runs as it
always did: the second implementation answers only where there is something the table does not hold.

**The engine is still `jen.config`'s (KEASTORE-006).** Kea's answer adds rows; it never chooses. With Kea silent, an install that reads
reservations from its database shows the database's reservations and says the configuration file's are not shown; an install that
must ask Kea refuses with a sentence. A read that could not be made is never an empty answer (KEASTORE-017).

**Which source a reservation came from.** A reservation in a reply does not say, and `operation-target` does not choose on
`reservation-get-page`: kea-dhcp4 3.0.5 pages through its sources in turn whatever target is named. With no hosts database it answered
the configuration file's reservations for every target, `database` included (2,005 of 2,005); with one, it answered the file's first
and the database's after them, for `database`, `all` and no target alike. What does say is the page: each reply's `next.source-index`
is 0 for the configuration file and 1 or more for a hosts database. So the configuration file's reservations are always taken from
`config-get`; Kea is asked for database reservations only when `config-get` names a hosts database; and of its pages only those of
source 1 and up are kept. A page that holds reservations and does not say its source is an answer Jen refuses to read. (The first
build of this trusted the target, and a real Kea with both sources showed every file reservation twice on the list: found by the run
against real Kea before release.)

**Writing a reservation in the configuration file is a whole `config-set`, through the change set (KEASTORE-016).** Never
`reservation-add` with `operation-target: memory`: it changes the running configuration outside the change set, whose digest guard
then reads Jen's own reservation as a stranger's change, and it makes Jen a second writer of the running configuration, which the file
proof (section 3.17) names as outside its supported case. What a whole `config-set` costs was measured before this was built, on a
memfile Kea with one reservation added each time:

| leases | reservations in the file | `config-set` | DHCP silent for |
|---|---|---|---|
| 0 | 0 | 0.005 s | not seen |
| 50,000 | 0 | 0.36 s | 0.36 s |
| 0 | 2,000 | 0.13 s | 0.16 s |
| 50,000 | 2,000 | 0.47 s | 0.48 s |
| 200,000 | 2,000 | 1.6 s | 1.6 s |

Kea reloads its lease file and every hook library on each `config-set` (about 7 ms per 1,000 leases, about 60 ms per 1,000
reservations), answers no DHCP packet while it does, and mostly loses the packets that arrive in that time (of 23 sent in the 0.47 s
window none was answered; service was back within 14 ms of the reply; a client retries). No lease is lost and the lease file is not
rewritten. So one action of a person is ONE change set, however many reservations it carries: an import of 500 rows is one pause and
not 500, and the Add and Edit forms say that saving applies Kea's whole configuration (or, on a server in File mode, restarts Kea).
`config-get` with 2,000 reservations is 418 KB in 14 ms; `config-write` after it takes 11 ms.

**Corrected (Q270, BS39).** That table was measured on kea-dhcp4 3.0.5 with a lease file and no clients, and its 1.6 s at 200,000 leases is not what a pause costs. With DHCP clients asking at the time, on 3.0.5 and 3.3.4, the pause is 0.45 to 0.49 s at 50,000 leases and 1.7 to 1.9 s at 200,000, and with a lease file that has not been compacted (four times the leases, `lfc-interval` 3600) 5.1 to 5.7 s at 200,000 (BR14, the pass on 7.3.0-beta.4). "A few thousand leases: under 0.1 s" had no measurement behind it and is gone from the admin guide.

Not measured: Kea 3.2.

**What real Kea answers to the host commands, by store (Q270; kea-dhcp4 3.0.5, 3.2.1 and 3.3.4 with a MySQL hosts database, and PostgreSQL on 3.0.5 and 3.2.1; 216 cells, each a command sent to a real daemon and its whole answer).** Every answer, result and text is the same on the three versions and on both backends. The world: client A reserved in the configuration file only, B in the hosts database only, C in both at different addresses, D nowhere.

| command | no `operation-target` | `database` | other targets |
|---|---|---|---|
| `reservation-get` | the FILE's copy for C (nothing says a second one exists), the database's for B, 3 for D | the database's copy: B and C's database copy, and result 3 "Host not found." for A, which is in the file only | `memory` and `all` answer as no target |
| `reservation-del` | deletes the database row (B, C); the file's copy of C stays; 3 for A (file only) and D | the same | not asked |
| `reservation-add` | adds to the database | adds to the database | `memory` adds to the running configuration only and the table is unchanged; `all` adds to both; `bogus` is refused (result 1, "not within expected set: (memory, database, all, default)") |
| `reservation-update` | acts on the database copy; 1 "Host not updated (not found)." for A and D | the same, and C's file copy does not change | `memory` changed the running configuration's copy of C, including its address, and left the database row; `all` changed both |
| `reservation-get-page` | file's reservations first (source-index 0), then the database's (source-index 1) | identical pages | `memory`, `all` and `bogus` give the same pages: the target is ignored |

Four facts the code rests on. (1) **A database reply carries no `host-id`**, and its keys (`boot-file-name`, `client-classes`, `hostname`, `hw-address`, `ip-address`, `next-server`, `option-data`, `server-hostname`, `subnet-id`) are all accepted by `reservation-add` with a new identifier. (2) **`reservation-update` replaces the whole reservation**: what the request does not carry is dropped (B's class was gone after an update that named only a hostname and an option) and the row's host id changes on every update, since it is a delete and an insert. (3) **`reservation-update` can remove the row it was asked to change, and that is Kea's own defect.** With two database rows at one address and `ip-reservations-unique` true or absent (the table has no unique index on the address, so Kea's own `reservation-add` or an SQL insert leaves such a pair), an update of one of them answers result 1 "Database duplicate entry error" and the row is gone afterward, with its option row; only the other row is left. With the switch `false` the same update succeeds. Jen cannot make Kea refuse before it deletes, so it refuses before it sends (below). (4) **`reservation-get-page` takes no notice of the target** (the `bogus` cell too), as section 3.19 already said of 3.0.5; Kea's own reference does not list the argument for that command, so Jen no longer sends it. A page of source 0 between pages of source 1 is still left out.

**Every host command Jen sends names the store it means (KEASTORE-021, Q270).** `host_writes.kea_get`, `kea_add`, `kea_delete` and the new `kea_update` send `"operation-target": "database"`, beside the reservation and never inside it. Without it `reservation-get` of a client that is in both stores answers the file's copy: a read, a delete, an add or a put-back that took that copy for the database's (an Edit of the table's twin, the restore's put-back, BS23, BS25) wrote one store with the other's contents. `memory` is never sent (KEASTORE-016). The configuration file's reservations are written only by a whole `config-set` through the change set.

**An Edit of a database reservation is one command, and deletes nothing first (KEASTORE-022, Q270; BS2, BS3).** `reservations._edit_in_database` used to send `reservation-del` and then `reservation-add`. A Kea that answered the delete after Jen's ten seconds removed the reservation after the page said "not changed" (BS2), and two rows at one address lost one (BS3: the add was refused, and so was the put-back). Now: (a) where addresses are unique (`kea_store.addresses_are_unique()`), if another client's reservation in the DATABASE holds the address in that subnet, the Edit is refused before anything is sent ("Kea holds two reservations for <address> in this subnet. Kea would refuse to write this one back, and it would be lost: remove one of the two first."); (b) the reservation as it is now is read with `kea_get` (database target) and everything the form does not show is carried; (c) ONE `kea_update` of the whole edited reservation; (d) result 0 is done. A transport failure of the update says "Kea did not answer in time. The change to <address> may still be applied: check the reservation before editing it again." and sends nothing more, because a second command on a reply that may yet arrive is exactly BS2. Any other result is read again: found, "Kea error: <text> - the reservation was not changed."; gone (Kea's defect above), the original is added back with the fields `reservation-add` refuses stripped, with the two put-back sentences the function had; the read itself failed, the "could not tell" sentence. The Edit POST asks `require_config_rows()` first, as the Delete does (BS23), and the form's Edit of a global reservation (subnet 0) is refused with the Delete's sentence (BS11).

**The restore of a `kea-api` file acts on the hosts database only (Q270, finding 1 of an outside review, BS25).** `dbexport._restore_kea_api_rows` read, deleted, added and put back with no target, so for a client that is also in the configuration file `reservation-get` answered the FILE's copy: with Overwrite and a refused add, the database row was replaced by the file's reservation and the page said "put back", and a database row with a file twin was exported and never restored. It now names `database` on every command (KEASTORE-021), strips what `reservation-add` refuses (`host-id`) from the put-back as from the add, treats a delete that answers 3 (the row went away between the get and the delete) as done, and says an outcome it cannot know: a transport failure at the get, the delete, the add or the put-back makes that reservation's row "not known" ("Kea did not answer, so Jen cannot tell whether this reservation was written. Restore the file again: a reservation that is already there is skipped."), the loop goes on, and the summary counts "added, skipped, failed, not known". The restore is still not atomic. Its audit detail carries the counts themselves (`added=`, `skipped=`, `failed=`, `unknown=`) instead of the number of result lines (BS26).

**Where reservations are in both stores, the list reads the whole table (measured, Q270, not changed).** When `[kea_db]` holds Kea's reservations and the configuration file also holds at least one, `kea_store.statements` hands out `host_rows.HostRows`, and `host_set.rows_of_table` reads the whole `hosts` table and its options, builds a dict per reservation, then filters, sorts and pages in Python. Measured on the test machine (4 vCPU, MariaDB 10.11, Python 3.12), a page of 25 by address, `pass/q270/m/FINDINGS.md`:

| reservations in `hosts` | file holds none (table's own SQL) | file holds one | process size, file holds one |
|---|---|---|---|
| 10,000 | 2 ms | 125 ms | 68 MB |
| 100,000 | 15 ms | 1,664 ms | 232 MB |
| 1,000,000 | 151 ms | 17.8 s | 1.87 GB |

A search for 100 rows costs as much as a page, because the read is the cost. In one holder the first statement reads the table (110,000 rows and 6.2 MB over the wire at 100,000) and the next four read none but still copy, filter and sort every row (142 to 680 ms); a second holder, which is the next page view or the next sort click, reads it all again (1.77 s). Four threads each loading the page five times at 100,000 took 38.8 s in all (7.2 s a load at the median, 9.2 s at worst; the process peaked at 607 MB), against 0.16 s and 51 MB with the file empty. The decision: it is not changed in Q270, because a bounded merge of the two stores is a change to the design of the door, and the guidance is to keep reservations in one place above about 10,000. Not measured: four threads at 1,000,000, and a populated `lease4` in the join.

**What the configuration file accepts (Q270, K5).** Two reservations of DIFFERENT clients at one address in one subnet of the file are accepted by `config-test`, `config-set` and `kea-dhcp4 -t` only with `ip-reservations-unique: false`; with `true` or absent all three refuse them with "There's already a reservation for this address". `kea_config_edit.add_reservations4` reads the switch from the configuration being changed and adds the second client where Kea would accept it (finding 2 of the outside review); a second reservation of one client in one subnet is refused whatever the switch says. The Configuration Doctor and Health do not report "Same address reserved twice" where the configuration they read says `false` (BS20); the identifier finding is unchanged.

### 3.20 An HA pair asked over its API (7.3.0-beta.5, Q269; written from measurements on a real pair of kea-dhcp4 3.0.5 and 3.2.1)

Section 3.18 left an HA pair unproven: which server to ask, and whether both hold the same leases. Q269 measured a pair and built three things on the result. The measurement is 836 answers of the two real servers of a pair, and a second run of Jen's own functions against that pair.

**What was measured.** Two kea-dhcp4 daemons in one private network namespace (never booted as a machine, nothing of the host's network), the hooks `lease_cmds`, `host_cmds`, `stat_cmds` and `ha`, a lease file (`memfile`, persisted), one /16 subnet of 4,095 addresses, heartbeat 2,000 ms, `max-response-delay` 5,000 ms, `max-unacked-clients` 0; hot-standby and load-balancing; commands over each daemon's UNIX socket; a relayed test client did DORA with both servers. 3.0.5 for every cell, 3.2.1 for the first seven.

- *Steady state.* Both servers reach `hot-standby` (or `load-balancing`) 4.0 s after the second starts, through WAITING, SYNCING and READY. With 200 clients, `lease4-get-all` and `lease4-get-page` (at 1,000 and 64) returned the same 200 leases in the same order on both servers, with no field different, and `stat-lease4-get` agreed after client traffic only. `cumulative-assigned-addresses` counts only the server's own DHCP; `assigned-addresses` counts the table.
- *A lease command is never copied to the partner.* `lease4-del`, `lease4-add` and `lease4-update` each answered 0 on the server that got them, and the partner never changed (watched 12 to 14 s, six heartbeats). The partner answers 0, not 3, to the same delete, because it held the lease; 3 appears only where no server holds one. In hot-standby and load-balancing, on 3.0.5 and 3.2.1.
- *A sync only adds.* A server that restarts pulls every lease from its partner. A lease deleted on one server only came back after the restart of the one that still held it. A `config-set` is a resync: on server 2 it pulled from server 1 and a lease deleted on server 1 only was then on both. A delete is final only when it is on every server and no resync follows from a server that still holds the lease.
- *A `config-set` is a change of state.* The server answers in 8 ms and is in WAITING (no DHCP from it) for about two seconds; steady 2.5 s after the answer; its partner does not take over meanwhile. Two at once, 10 ms apart: both WAITING, steady 6.5 s (hot-standby) or 4.5 s (load-balancing) after the second answer, and no server answers DHCP in that time. Leases survived (278 equal 278).
- *"The active server" is wrong after a link cut.* With the peer link cut and both daemons and control sockets up, `status-get` showed `communication-interrupted` from about +3.5 s and both servers `partner-down` from +5 s, each holding every scope and answering DHCP: 16 of 16 test clients were offered the same address by each. After the link returned both were steady in 3.0 s and the leases made during the split were the same addresses. A kill -9 of one server: the survivor is `partner-down` at +5.3 s, `lease4-get-page` answered in all 45 polls, 76 of 78 clients were ACKed.
- *The HA hook opens its own listener* on each peer URL by default (multi-threading on, `http-dedicated-listener true`); a dedicated listener on the control socket's own port makes the daemon refuse to start. kea-dhcp4 3.2.1 refused an HTTP control socket without TLS, as section 3.18 records.

**What Jen does because of it.**

1. *A lease delete goes to every server* (`api_engine._delete_on_every_server`, KEASTORE-011 as amended): `lease4-del` to each configured server, the active one first, 0 or 3 accepted from each, `Released.servers` saying which answered what. A server that did not answer is named in the sentence the release shows ("it can come back"), a fault of the active server is the error it always was and the partner is not asked, and a bulk delete asks a server that has already been silent once per run. With one server it is the one command it was.
2. *Health asks the pair* (`health._kea_pair`, check id `kea_pair`): one `status-get` a server for the `high-availability` part (`kea_ha.ha_status`) and, where leases are read from Kea, one `stat-lease4-get` a server (`kea_ha.lease_counts`, `count_differences`). The tolerance is the larger of 10 addresses and one percent of the larger count: a few seconds of DHCP explain a difference, and a pair that is not copying shows one that only grows. The check can say "both servers say the other is down", which is the one case the lease list cannot be trusted.
3. *A change set changes one server at a time* (`kea_changeset._wait_for_ha`): between one target's commit (an API `config-set`, or a restart) and the next target's, it polls the committed server's `ha-heartbeat` every 0.5 s, for at most 15 s, until it reports `hot-standby`, `load-balancing` or `partner-down`. A server that reports no HA state is not waited for, a single target never waits, a timeout continues with one warning (the configuration is already proved by the earlier phases), and a rollback's put-back waits between servers too.

**kea-dhcp6's own HA (7.4.0, Q282).** Jen shows and alerts on it and does not operate it. The readers take the service (`kea_ha.ha_status(server, "dhcp6")`; `ha_config` reads the map of either daemon); `kea.get_all_server_status` rows carry `ha6_state`, `ha6_partner`, `ha6_asked` and `ha6_member`, and they SEND NOTHING to kea-dhcp6: the alert loop (`alerts.check_ha6_in_the_loop`, with IPv6 on, more than one server and a kea-dhcp6 that answered its probe of that pass) is the one sender of kea-dhcp6's `ha-heartbeat`, and the only writer of the record the rows read (`kea._LAST_HA6`, 90 seconds; an older answer is "not asked", and with IPv6 off the record is not read), so no page view, dashboard poll or scrape waits on a kea-dhcp6 that hung after its last probe. The Servers page's kea-dhcp6 panel (`status-get`), `status.json?service=dhcp6` and the change set's wait stay live: a person asked for those. The `ha_failover` alert is the one type, with kea-dhcp6's state under `<server id>:dhcp6` in BOTH stores (the record `alert_state:event:ha_states` and the condition row `alert_state:ha_failover:<key>`) and the daemon named in the message; the prune of the record and `_clear_orphan_states` keep both keys of a server that exists, and drop kea-dhcp6's when IPv6 is off or the server has no kea-dhcp6 address (`alerts._ha6_live_keys`, `clear_orphan_ha_states`). The change set's wait (`kea_changeset._wait_for_ha`) asks the same of kea-dhcp6. Not done: the HA actions and Planned maintenance for kea-dhcp6, Compare Leases for IPv6, the dashboard widget's IPv6 column, choosing the active server by kea-dhcp6's state (`get_active_kea_server` stays kea-dhcp4's) and Explain's log order. The kea-dhcp6 replies the tests use are the recorded ones of a real kea-dhcp6 3.0.5, 3.2.1 and 3.3.4 (`tests/vectors/q282_ha6_replies.json`): `ha-heartbeat` carries `state` and `scopes` and no `partner-state`, `status-get` carries the same `high-availability` block as kea-dhcp4's, and a kea-dhcp6 with no HA hook answers `ha-heartbeat` with result 2 ("command not supported"). (Q283, F2) A steady state beside a partner that does not answer is not healthy, for both daemons and on every surface: `kea_ha.partner_unreachable` (the partner's `status-get` `last-state` is `unavailable`, or it is not in touch) is the one definition, asked by the Servers page, by Health (`kea_ha_state`, `kea6_ha_state`, `kea_pair`; one `status-get` a server a run, `health._ha_status_of`) and by the `ha_failover` alert, which tells `<state> (partner unavailable)` through the same delivery contract. `status-get` is sent only for a steady state, and kea-dhcp6's is sent by the alert loop beside its heartbeat (it stays the one sender; the answer is remembered in `_LAST_HA6` as `partner_unreachable`). Not done: the Dashboard's HA widget still reads the local state only.

**Proven on a real pair (3.0.5 hot-standby, Jen's own functions inside the namespace).** Both servers up: a lease was held by both, Health `ok` ("assigned counts agree"). A release answered `[server1 0, server2 0]`, the lease was on neither, and it stayed off both through a restart of server 2 and then of server 1. The control, a delete on server 2 only, left the lease on server 1 through a restart of server 1. With server 2 killed, the release deleted on server 1, answered the sentence for server 2 and Health warned ("server2 does not answer; server1 is in partner-down"); after server 2 returned the lease was still on it, a second release answered `[3, 0]`, and Health was `ok` again.

**Two things changed in Q270.** (1) *A server in `passive-backup` or `backup` rests there* (BS14): `HA_RESTING_STATES` lists them with `hot-standby`, `load-balancing` and `partner-down`, so a change to a passive-backup pair no longer waits 15 seconds for a state it is already in and says "had not returned to its HA state". (2) *A hung server costs one probe round, not ten* (BS4): `kea.get_active_kea_server` asked each server twice per call and stamped its cache with a time taken before the probes, so after a 20 s probe the cache was already stale and the next call probed again (a bulk release of 50 took 904 s). It now asks each server once with a ten-second timeout (`_PROBE_TIMEOUT_S`), remembers a server that did not answer for the cache's whole life, and stamps the cache when the answer arrived; ten calls in a row against a socket that accepts and never answers took 0.5 s where the base took 10 s. Pages that make their own `kea_command` calls still wait per call with a hung Kea (BS43, registered).

**What was not measured, and so is not claimed.** `ha-maintenance-start`; a firewall cut (a proxy stood in for the link); `max-unacked-clients` above 0 and Kea's default delays; HA with TLS; 3.2.1 for the cells after the seventh; client loss during a `config-set` or two together; renewals; `lease4-wipe`; a lease store in MySQL or PostgreSQL shared by the pair; and, on a real pair, both servers `partner-down`, the count warning and the change set's wait (each is tested against recorded replies only). **What is not built:** the union of every server's list (it doubles every read and needs a rule for which copy wins), so the list is still the active server's; the check warns instead.

**The export of Kea's reservations (Q269, R37).** Section 3.19's three sources have three exports. `kea_store.export_kind` says which an install writes: Kea's MySQL tables where reservations are read from them (the export of 7.3.0-beta.4, unchanged and held by a test on its record), the `kea-api` export where they are asked of Kea and Kea's own configuration names a hosts database, and none where Kea keeps its reservations in its configuration file only (Config history holds them). `kea-api` version 1 is the envelope of every export with `data.reservations` as the objects `reservation-get-page` returned, `_meta.kea` and `not_included`; Kea is asked before anything is written and a Kea that did not answer in full leaves no file (`dbexport.write_kea_api_export`, through `publish_backup`). Its restore sends `reservation-add` through `host_writes`, not atomically, with Kea's own checks; a file of the other kind is a `StoreMismatch` before anything is touched. Everything that works only on Kea's MySQL tables is behind `kea_store.supports`: migrate, identifier repair, restoring a table export, the lease-table export and the database ping.

### 3.21 Plugins read Kea's data through the door (7.3.0-beta.7, Q271)

Sections 3.18 to 3.20 moved Jen's own reads of Kea's leases and reservations behind `jen/services/kea_store/`. Six bundled
plugins still wrote `SELECT ... FROM lease4` and `FROM hosts` on `plugin_api.get_kea_db()`, twelve statements, and so read
tables that are empty or unreachable on every install the three sections made possible. `jen/services/plugin_store.py` is
the plugin-facing read: `leases4`, `leases4_of_subnet`, `leases4_of_mac`, `reservations4`, exported by `jen.plugin_api`.

- **No new way in.** Each read calls a function of the door (`active_leases_of_subnet`, `active_leases_of_mac`,
  the statements connection's `alerts_check_alerts_1` and `health_doctor_hosts_1`; from 7.3.0-beta.8 `active_leases_of_macs`,
  the one lease read the door gained for a plugin: `leases4_of_macs`, several clients in one read). The module names no table of Kea's and
  is not on the door's reviewed lists.
- **Scope `ALL`.** A plugin's job has no account. The plugin applies the subnet rules to what it shows, as it did to its own
  statements; the read cannot, since it does not know what the plugin will show to whom.
- **A failure is a failure.** The functions catch nothing: `StoreUnavailable`, or the database's own error, reaches the
  plugin. A plugin that decides from the read stops on a failure: DNS Sync plans nothing (before its 1.2.0 a failed read was
  an empty source and its planner removed every record of its own), Presence, IPAM and Network discovery raise their own
  strict failure; the pickers of Watchdog and Wake-on-LAN show nothing and log (KEASTORE-023).
- **Whole, or a failure (7.3.0-beta.8, Q272, KEASTORE-024).** On an install that reads reservations from Kea's tables, the
  reservations of Kea's configuration file are read beside them by asking Kea. For a page a Kea that does not answer means
  "the file's are not shown", and the page says so. A plugin is told "these are all", so `reservations4()` asks
  `refuse_if_file_may_hold()` for Kea's file before the read, asks `refuse_if_kea_stopped()` that Kea still answers after it (Q275), and raises: 7.3.0-beta.7 answered the table's rows alone, and DNS
  Sync removed the records of the file's reservations. The same rule inside DNS Sync: an IPAM source or a saved subnet
  selection that could not be read plans nothing.
- **A plugin's credential goes to the configured address only (7.3.0-beta.8).** DNS Sync and Presence open each outbound
  request with an opener of their own that refuses a redirect; `urlopen` followed one and re-sent the request's headers.
- **A fixed shape.** A lease is `ip`, `hostname`, `mac_hex`, `subnet_id`; a reservation is `ip`, `hostname`, `ident_hex`,
  `ident_type`, `subnet_id`. The rows of the door carry more and differ by engine; a plugin is given what both engines have.
- **The manifest key `kea_stores`.** `plugins.kea_store_ok` compares it with `kea_store.engine()`. The result is a chip on
  the Plugins page and a Health row (`plugin_stores`), never a refusal to load: a third-party plugin's pages that read
  nothing of Kea's must not disappear on the day an operator moves Kea's leases to a file. An empty list says "reads nothing
  of Kea's" and gets no chip (7.3.0-beta.8).

- **The IPv6 reads (7.4.0-beta.2, Q279, KEASTORE-034).** `plugin_store` gained `leases6`, `leases6_of_subnet`, `leases6_of_duid`,
  `reservations6` and, beside them, `ipv6_enabled`, `subnet6_map` and `subnet6_for_ip`; `plugin_api` exports them and stays at version 3 (a
  name added is not a version). They call `lease6_page` and `reservations6` of the door with `Scope.ALL`, so they answer the same on Kea's
  tables, on a database kea-dhcp6 reaches itself, on a lease file and on its configuration file, and they carry the same three rules. A
  read that could not be made raises. `reservations6()` passes the literal `whole=True` (KEASTORE-031): kea-dhcp6 is asked for its
  configuration file at that moment, and a file part that was not read is a raise on both engines, so the database's rows alone are never
  given as every reservation; a database copy the file shadows is left out. The IPv6 switch is the new rule: while `ipv6_enabled` is
  false each of the four raises "IPv6 is off in Jen." before a command is sent, never an empty list, because a plugin that removes what its
  source no longer holds (DNS Sync) would read an empty list as "none wanted". A subnet id in an IPv6 row is an IPv6 id and a plugin judges
  it with `can_access_subnet6`. The rows are fixed shapes like the IPv4 ones: a lease is `address`, `prefix_len`, `lease_type`, `duid_hex`,
  `iaid`, `mac_hex`, `hostname`, `subnet_id`, where `mac_hex` is a hardware address kea-dhcp6 captured and `""` for a lease that only has
  a DUID-LL or DUID-LLT; a reservation is `addresses`, `prefixes`, `hostname`, `ident_hex`, `ident_type`, `subnet_id` (None for a global
  one, the door's 0). Tests: `tests/test_q279_plugin_reads.py`; the daemons' own answers are `tests/kea_compat/` (`test_lease6_reads.py`,
  `test_reservations6.py`).

Threat model: nothing new. A plugin already ran in Jen's process with Jen's database accounts; it now reads less directly.

### 3.22 IPv6 is monitored (Q278; pool and probe facts measured on kea-dhcp6 3.0.5, 3.2.1 and 3.3.4)

Until Q278 nothing watched kea-dhcp6: no Health row, no alert, no pool figure. Four decisions shape what was added.

- **Is kea-dhcp6 answering, per server.** `kea6.probe_kea6_health(server)` sends one `version-get` with the IPv4 probe's own limit and
  remembers the answer beside kea-dhcp4's (`kea._HEALTH_CACHE`, key `("dhcp6", server id)`). A server Jen has no kea-dhcp6 address for is
  `configured` False and is never down; so is one whose Control Agent answers that its forwarding socket is not configured for dhcp6 (Q279: it runs no kea-dhcp6, and a condition already open for it is ended without a recovery alert). The alert text names the server only; Kea's own words, which can carry the control socket's address, go to Jen's log once per outage (Q279). The alert loop probes at kea-dhcp4's cadence, only with IPv6 on, and feeds the existing `kea_down` /
  `kea_up` condition under the state key `<server id>:dhcp6`; Health probes on demand (`kea6_reachable`, which has no row at all while IPv6 is off); a page render reads the remembered
  answer and never probes, and neither does the dashboard's Needs attention data, whose Health run is told `probe_kea6` False (Q279) and whose drift check leaves out the IPv6 half (Q280). `version-get` does not name the daemon that answered (measured), so from 7.4.0-beta.2 the probe's request names kea-dhcp6 in direct mode too (`name_the_daemon`): on Kea 3.2 and 3.3 a kea-dhcp4 at that address refuses it and reads as down with Kea's words; 3.0 ignores the key, and there such an address still reads as up.
  That is registered, not fixed: the cheap confirmation, `config-get`, returns the whole configuration with its database passwords.
- **A pool has a size only when the size means something.** `jen/services/pools6.py` (pure) reads a subnet's `pools` and `pd-pools` as
  kea-dhcp6's `config-get` returns them. A capacity is FINITE up to `FINITE_MAX` (1,048,576) addresses or delegated prefixes, separately;
  above it there is no bar, no percentage and no alert. A delegated-prefix pool holds `2 ** (delegated-len - prefix-len)` prefixes and an
  excluded prefix is NOT subtracted (it is carved out of each delegated prefix; the daemon's own `total-pds` agrees). Use is the current
  leases INSIDE the pools, so it never passes the capacity. A subnet with a pool Jen cannot read has no finite capacity of that kind: a
  percentage over part of the pools would be too high. The door gives `pool6_subnets`, `pool6_capacities` and `pool6_use(scope=)`; they
  ride with the `config-get` reading the door already keeps for the reservations and raise the store's refusal, never a zero.
- **No new alert type.** The existing down/up, utilization, exhaustion and new-lease types fire for both families and the text names the
  family; an operator's own template keeps winning. `alert_channels.subnet_scope` lists IPv4 subnet ids, so an IPv6 subnet's alert is sent
  with `access.paired_v4_id(subnet6)` and `scoped=True`: an unpaired IPv6 subnet reaches only the channels with no scope, never every
  channel, and an IPv6 id is never passed as if it were an IPv4 id. The pass reads the IPv6 leases ONCE (`check_ipv6_conditions`) for the
  DUID links, the new lease and the pool use, after the Kea pool connection of the IPv4 block is returned. Stale reservation, the
  forecast, new device and new reserved lease stay IPv4-only.
- **Which device a DUID is.** `device_duids` (migration 45) maps a DUID to `devices.mac`: `captured` when kea-dhcp6 put a hardware address
  on a lease of that DUID, `manual` when an administrator linked it; a capture never overwrites a manual link. A MAC that can be read out
  of a DUID-LL or DUID-LLT is Jen's inference, so it is OFFERED on the row and applied only by an administrator's click. Both routes hold
  the caller to the IPv6 subnet of a current lease of the DUID AND to the device's own subnet; a DUID the caller cannot see and a DUID
  that does not exist get the same answer. There is no foreign key to `devices`: a link outlives a deleted device, as the plugin tables
  keyed by MAC do, and is ignored while the device is gone.

The same Q closed the one P1 of the pass on 7.4.0-beta.1 (KEASTORE-031): a reader of IPv6 reservations that counts, filters, stores or
decides never takes the hosts tables alone for the whole when kea-dhcp6's configuration file part was not read.

Six layers. Live: the probe, `pool6_use`, the links. Persisted: `lease6_history.pool_na/pool_pd/used_na/used_pd` (NULL is "no finite
pool, or not read"), `device_duids`, `alert_state:*:<id>:dhcp6` and `alert_state:*:v6:<subnet>:na|pd`. Derived: the cards' bars, Reports'
peaks, `/metrics` (`jen_subnet6_pool_size`, `jen_subnet6_pool_used`, `jen_kea6_server_up`; no sample where not read). Delivered: the
alerts, through the pair's scope. Restored and exported: both tables are in the full export of Jen's database
(`tests/test_q278_devices.py::TestSixLayers`, `tests/test_migrations.py::TestMigration45Ipv6PoolsAndDeviceDuids`).

Threat model: one new write surface, the two link routes (admin, CSRF, subnet access twice, audited). Nothing new leaves Jen: the probe
sends the command the IPv4 probe sends, to the address already configured for kea-dhcp6.

## 4. CI/CD verification

As of the process work following the v4.4.10 audit series:

- **`tests.yml`** (reusable workflow) runs on every push and PR via
  `ci.yml`, and gates every tagged release via `release.yml`. A tag is
  pushed only after CI is green on its commit, so since Q287 the release
  run first asks GitHub for a completed, successful run of `ci.yml`
  started by a push to this repository for exactly the commit the tag
  resolves to (job `already-tested`): with one, the tests are not run a
  second time; with none, or with no answer, they run in the release
  run as before. The commit tested is still the commit archived, signed
  and published. What the workflow runs:
  - `pytest` against a real MariaDB service container — the full test
    suite, not a subset.
  - `bandit` (static security analysis) against `jen/` and `plugins/`,
    diffed against `.github/bandit-baseline.json` — a snapshot of
    findings that existed as of this writing, each manually traced and
    verified safe (whitelisted table/column names, int()-cast values,
    the TOFU SSH model described above). New findings introduced after
    the baseline fail CI; the existing, reviewed backlog doesn't block
    anything.
  - `pip-audit` against the actual installed dependency set.
- **`/api/v1/health` answers from Jen alone and carries only `jen_version`
  (v5.65.6, Q95; trimmed to this in v5.65.12, Q101 a).** The self-updater
  confirms the running version by polling it with a 5 s timeout, and the restore's
  health poll does the same; it used to call Kea live, twice, so with Kea unreachable
  (a condition Jen is meant to survive) it took ~20 s and a HEALTHY update or restore
  was rolled back — it still never calls Kea. Its body used to also carry `kea_up`,
  `kea_version`, `kea_checked_at` and `subnets`: v5.65.8 added a per-server list to
  this public page, v5.65.10 moved that (as `servers`, cached, no extra probe) to the
  key-gated `GET /api/v1/health/kea` but kept the single-server summary and the
  subnet count here, and v5.65.12 established that every real consumer of this route
  (the self-updater's version confirmation, the restore poll, the system suite) reads
  `jen_version` only — the rest was reconnaissance for no benefit to a caller with no
  key, so it moved there too. `GET /api/v1/health/kea` probes the active server
  once: `probe_kea_health(server)` is the one Kea probe (a single `version-get`
  that also writes the cache entry), used by `kea_is_up`, the status page and the
  API alike, and the active server is chosen from the cache (`cached_active_server`),
  not by re-running the HA election. It used to make two to six calls, so a dead
  server cost two timeouts.
  `tests/test_health_endpoint.py` and system scenario 11 pin it.
- **`kea_command()`'s transport exceptions are canned (v5.65.12, Q101 b).**
  A `ConnectionError` and a `Timeout` were already canned (the connect message
  names the API URL — admin-facing and useful, kept); the catch-all
  `except Exception` below them used to return the exception's own `str(e)`,
  rendered verbatim on the dashboard's config-error banner and the Doctor page —
  a TLS handshake failure, a malformed response, anything else the transport
  raised. It returns a generic sentence now and logs the exception with the URL
  and command name. `tests/test_no_raw_exception_leaks.py`'s scanner gained a
  pattern for this exact shape (a plain `{"text": str(e)}` result dict, which
  none of its `flash()`/`jsonify()`/`api_error()` patterns ever matched) so a
  regression here is caught the same way a route-level leak is.
- **Dependabot** watches the GitHub Actions used in these workflows and
  opens PRs to bump pinned commit SHAs forward when new releases exist.
- **`system-tests.yml`** (v5.64.x, Q84) sits beside `kea-compat.yml`: weekly, on
  demand and on release-candidate tags, and deliberately NOT called from `ci.yml`
  or `release.yml`, so a slow or flaky boundary test never reddens a push or a tag.
  `tests/system/` runs Jen under gunicorn against real Kea hosts (kea-dhcp4, sshd
  and the helper Jen installs), MariaDB and two fault injectors, with no mocks.
  Since Q275 each Kea host of the default stack also runs a real kea-dhcp6 on a MariaDB
  database of its own, and scenario 33 reads the IPv6 pages against it. Since Q276 each Kea host of the lease-file stack also runs a kea-dhcp6 on a lease file
  with no database, and scenario 34 reads and releases its IPv6 leases through Jen (no `[kea6_db]`, so the API engine); the Kea compatibility job runs a second
  kea-dhcp6 on a lease file in every leg (`KEA_COMPAT_URL6F`).
  Since v5.65.6 it also runs on every `vX.Y.Z-beta.N` tag, the CRITICAL subset only
  (Docker boot, restore, the change-set partial failure, both rollback scenarios,
  and `/api/v1/health` with Kea frozen; since Q276 also scenario 33, the IPv6 pages against a real kea-dhcp6, and scenario 34 in the lease-file job); the full set stays weekly / rc / dispatch.
  It exists to hold two invariants the unit suite cannot: (1) a config change set
  never raises out of `kea_changeset` and never leaves the servers disagreeing,
  including when a restart fails after the write (the before-config is re-applied
  and the server restarted again, reported `rolled_back` or `rollback_failed`);
  (2) the image Jen ships actually boots (`WORKDIR /opt/jen` plus gunicorn's
  `--chdir`), which the `shipped-compose` job proves with a real
  `docker compose up` of the shipped compose file.

None of this replaces a real external security audit. It's the
realistic, zero-budget equivalent: automated checks that catch
regressions and known-CVE dependencies going forward, plus a documented
paper trail for what's already been manually reviewed.

## 5. IPv6 support (v5.0)

v5.0 added IPv6 (DHCPv6) support alongside Jen's existing IPv4 management —
read-only visibility across every major page, plus write support for
reservations and subnet pool/timer editing. This section describes what's
covered, what's deliberately deferred, and the design decisions that keep
it a genuinely additive change rather than a rewrite.

### 5.1 Off by default, verified off by default

`ipv6_enabled` (a `settings` table key, same pattern as `restart_pending`)
defaults to `false` on every install — new and existing. Every v6 code
path is written to check it first: `SUBNET6_MAP` is never populated for
display, no v6 nav/UI element renders, and no v6 Kea command fires unless
it's explicitly on. This isn't just a design intention — it's the single
most heavily tested property in the v6 test suite (`tests/test_kea6_*.py`,
`test_kea6_config.py::TestZeroBehaviorChange` and equivalents throughout), because a
regression here would mean every v4-only install silently starts doing
extra work or showing broken UI on upgrade. `[kea6]`/`[kea6_db]`/
`[subnets6]` are all optional `jen.config` sections; when absent, every
v6 connection value falls back to its v4 counterpart at config-load time
(`jen/config.py`'s `AppConfig.apply()`) rather than requiring separate
credentials — the common real-world case is one Kea Control Agent
proxying both `kea-dhcp4` and `kea-dhcp6`, and one shared MySQL database.
The one exception (v5.10.0): in `connection_mode = direct` there is **no**
fallback for `[kea6] api_url` — a `kea-dhcp4` daemon can't answer DHCPv6
commands, so v6 needs its own control-socket URL or v6 API calls return
an error dict.

### 5.2 Data model

- **`SUBNET6_MAP`** is a fully independent map keyed by Kea's own v6
  subnet IDs, which do **not** share a numbering space with v4's — the
  same integer can validly appear in both `[subnets]` and `[subnets6]`
  and refer to two unrelated subnets. An optional `paired_subnet4_id`
  field (a third comma-separated value in a `[subnets6]` entry) lets an
  admin explicitly associate a v6 subnet with its v4 counterpart so the
  Subnets page renders them as one card with two detail blocks.
  Deliberately config-driven, not auto-detected by name/VLAN matching —
  guessing wrong and silently merging two unrelated subnets is worse
  than requiring one config line.
- **`hosts` is the same table for v4 and v6** — it gained
  `dhcp6_subnet_id`/`dhcp6_client_classes` columns alongside its existing
  v4 columns (this is Kea's own schema, not something Jen added). One
  `hosts` row (one DUID) can carry both a v4 and a v6 reservation at
  once.
- **`ipv6_reservations`** is a genuine one-to-many junction table off
  `hosts` — a single device can hold both an address (IA_NA) reservation
  and a delegated-prefix (IA_PD) reservation simultaneously. Every v6
  reservation read/write path in Jen represents this directly (a device
  row with a list of reservations), not retrofitted from a
  one-reservation-per-device assumption inherited from the v4 code.
- **`lease6`** columns are read from `SHOW CREATE TABLE` against the
  database `kea-admin db-init` creates for each supported Kea (3.0.3, 3.2.0,
  3.3.1 — recorded in the kea-compat artifacts and asserted by
  `tests/kea_compat/test_db_moves.py`), not assumed from the v4 schema:
  `address` is **`BINARY(16)`** — sixteen raw bytes, not the `INET_ATON`
  integer v4 uses and not the `VARCHAR(39)` text this note used to claim
  (v5.67.0-beta.16, Q130); `ipv6_reservations.address` and `excluded_prefix`
  are `BINARY(16)` too; `duid` is `VARBINARY(130)` like `hwaddr`;
  `hwaddr`/`hwtype`/`hwaddr_source` were added in a later Kea schema
  version so are nullable. **Every IPv6 reader goes through
  `kea6._addr_text()`** (16 bytes → the compressed text, a `str` unchanged,
  `None` unchanged), in Python rather than `INET6_NTOA`, so one path serves
  MariaDB 10.11/11.4 and MySQL 8.0. A lease6 search for a *whole* address is
  an exact `address = INET6_ATON(…)`; any partial search (a fragment) is
  filtered in Python over the converted text, hostname and DUID of the rows
  the subnet/type/state filters leave — IPv6 tables at this scale are small.
  Jen never writes these columns: reservations go through Kea's `host_cmds`
  hook, which takes text. MAC display for a v6
  lease prefers Kea's own populated `hwaddr` when present, falling back
  to manual DUID-LL/DUID-LLT parsing (`jen/services/kea6.py`,
  `extract_mac_from_duid()`) only when it isn't — and returns nothing
  (never a guess) for DUID-EN/DUID-UUID, which have no embedded
  link-layer address at all.
- **`lease6_history`** is a separate table from `lease_history`, not
  columns bolted on: v4's single active/dynamic/pool-size-percentage
  model doesn't map onto v6, where IA_NA and IA_PD are different,
  non-comparable quantities and a `/64` pool has no finite "percent
  used" the way a v4 `/24` does. Active-lease counts are tracked
  per-type. Since 7.4.0 (Q278, migration 45) the table also has
  `pool_na`, `pool_pd`, `used_na` and `used_pd`: the addresses and the
  delegated prefixes a subnet's pools hold and the current leases
  inside them, stored only where the pool is FINITE
  (`pools6.FINITE_MAX`, 2**20: a `/108` of addresses, or that many
  delegated prefixes) and NULL otherwise, and NULL for all four when
  kea-dhcp6's configuration could not be read. A `/64` of addresses
  still has no percentage. The sizes come from kea-dhcp6's own
  `config-get` (`kea_store.pool6_use`), the one definition the alerts
  judge too (see 5.4).

### 5.3 The enable/disable toggle reaches real infrastructure

Flipping "Enable IPv6 support" (Settings → Kea, superadmin
only) is two layers, not one: the `ipv6_enabled` display flag above, and
actual SSH-driven service-state orchestration
(`jen/services/kea6.py::set_ipv6_service_state()`) that connects to
every configured Kea server, confirms `kea-dhcp6.conf` genuinely exists
first (Jen never authors one from nothing), and runs
`systemctl enable --now kea-dhcp6-server` (with the same dual-name
fallback to `isc-kea-dhcp6-server` the v4 restart logic already has).
The display flag only flips to enabled if **every** server succeeds;
disabling always flips it off regardless of partial SSH failure, since
"off" is the safe state to fail toward and any server that didn't
actually stop is surfaced as an error rather than silently trusted.

### 5.4 Write-side: reservations and subnet editing

Both go through the same trust boundary already established for v4
(§3.3), not a new one:

- **Reservations** use Kea's own `reservation-add`/`reservation-del`
  commands via the Control Agent API (`host_cmds` hook — the same one
  the v4 add/edit-reservation flow already requires), not direct SQL
  writes to `hosts`/`ipv6_reservations`. This keeps Kea's in-memory host
  cache and the database in sync automatically.
- **Subnet pool/timer editing** reuses the exact SSH config-push pattern
  from §3.3 and the v4.4.24 Preview & Validate work: a generated Python
  script patches `kea-dhcp6.conf`, tests it with `kea-dhcp6 -t` against a
  temp file, and only replaces the live config (after a backup) if the
  test passes. The dry-run preview endpoint never writes to the live
  config under any outcome — this is directly tested
  (`TestEditSubnet6PreviewRoute`) by asserting the SSH session only ever
  sees one command (the test), never a second apply/restart call. What's
  genuinely different from v4: `preferred-lifetime` and `valid-lifetime`
  are distinct fields (v4 only has one), DNS is delivered via the
  `dns-servers` option (code 23, space `dhcp6`) rather than v4's
  `domain-name-servers`, and there's no `routers` field at all — DHCPv6
  has no default-gateway option; that's Router Advertisement's job,
  entirely outside Kea.

**Author Kea Config is a change set too (v5.68.0-beta.16, Q151).** The generated-script description above is the preview/edit path;
the authoring route that writes a whole `kea-dhcpX.conf` goes through `kea_changeset.apply_change()` (§3.11) like every other write - every subnet name is
validated before anything is touched, every target must report helper build 13+ (the legacy `sudo python3` script is never used for it: it could not create the
file private or put a failed write back), and Jen's own subnet record is written inside the change set by a `finalize` callback whose failure puts every
server's config back.

### 5.5 What's explicitly deferred, and why

Stated plainly rather than left to be discovered mid-implementation:

- **Cross-protocol device correlation.** Jen does not attempt to link "this
  v6 lease" and "this v4 lease" as the same physical device. Privacy-extension
  IPv6 addresses rotate, and DUID-to-MAC extraction only works for two
  of several DUID types (DUID-LL, DUID-LLT — not DUID-EN or DUID-UUID).
  A wrong automatic correlation is worse than none; v4 and v6 device
  lists are genuinely separate. `jen/services/kea6.py::list_lease6_devices()`
  groups v6 leases by DUID (so one device's IA_NA and IA_PD leases
  collapse into one row) but never cross-references the v4 `devices`
  table.
- **No v6 equivalent of the IP Map page.** Full-address-space
  enumeration doesn't extend to a `/64` — there's nothing meaningful to
  render. If an address-list view is ever wanted for v6, it would need
  to be "reservations + active leases only," a genuinely different page,
  not an extension of the existing one.
- **IPAM Lite's address map and Network Discovery's scan remain IPv4-only.**
  Full-address-space IPAM and active network scanning don't have a sane v6
  equivalent at homelab scale for the same "/64 has no finite space to
  enumerate" reason as the IP Map. From Q285 IPAM Lite 1.10.0 shows an IPv6
  subnet as a PREFIX instead: its pools and delegated-prefix pools from
  kea-dhcp6's configuration (`subnet_context.subnet6_context`), and a list of
  what is known in it (reservations, current leases, the operator's own
  entries, which it can add, edit, delete, import and export). Every size is
  arithmetic; nothing walks a prefix (`tests/test_q285_ipam6_pure.py::TestSizesAreArithmetic`).
  An IPv6 subnet id is another numbering than an IPv4 one, so every row of
  IPAM's tables carries its `family` and every statement on them names it,
  in IPAM and in the plugins that read its entries (PLUGIN6-001).
  For Network Discovery this is the SCAN, and it stays so: from Q285 (plugin
  1.5.0) the plugin also has a passive IPv6 view (kea-dhcp6's leases and
  reservations beside `ip -6 neigh show` on the Jen host, run list-args as
  Jen's own user; nothing sent, nothing stored, scoped by the IPv6 subnet
  before anything is matched), and a source test refuses any walk of an IPv6
  prefix, any IPv6 probe and any multicast address in the plugin
  (`tests/test_q285_plugins_pure.py::TestDiscoveryNeverSweeps`). Wake &
  Actions 1.4.0 lists kea-dhcp6's reservations as wake candidates and still
  sends the one IPv4 broadcast (no IPv6 multicast wake exists in it), and
  Presence 1.4.0 reads the IPv6 neighbor table and kea-dhcp6's leases by
  hardware address; its only IPv6 transmission is one unicast UDP datagram
  to an address it already holds for a tracked device. With `ipv6_enabled`
  off each of the three is byte for byte its earlier release.
- **Alerting for IPv6 (Q278, 7.4.0).** No type has an IPv6 twin: the
  existing types fire for both families, one switch each, and the
  message says which. `kea_down`/`kea_up` also run per server for
  kea-dhcp6 (state key `<server id>:dhcp6`; a server with no kea-dhcp6
  address is never down). `utilization_high`/`pool_exhaustion` and
  their recoveries run for an IPv6 subnet's FINITE pools, addresses
  and prefixes apart (state keys `v6:<subnet id>:na` and `:pd`), with
  the IPv4 settings and hysteresis; a `/64` of addresses has no
  percentage. `new_lease` fires for a DUID the loop has not seen since
  Jen started. `new_device`, `new_reserved_lease`, `stale_reservation`
  and `pool_forecast` stay IPv4. A read the store refused judges
  nothing and changes no state. A channel's `subnet_scope` lists IPv4
  subnet ids, so an IPv6 subnet's alert reaches a scoped channel only
  through the IPv4 subnet it is paired with, and an unpaired subnet's
  reaches the channels with no scope. See the comment block above
  `ALERT_TYPE_LABELS` in `jen/services/alerts.py` for the full per-type
  reasoning, including the discovery that `reservation_added`,
  `reservation_deleted`, and `kea_config_changed` aren't wired to fire
  from any route for either family.
- **Heavy prefix-delegation topologies.** This covers straightforward
  dual-stack LANs (address reservations, a delegated-prefix reservation
  or two) well. A full PD-relay-chain setup is a different, harder
  problem that would need its own scoping.

## 6. Serving model (v5.5.0)

Through v5.4.x, `run.py` *was* the server — `werkzeug.serving.make_server`
/ `app.run`, i.e. the Flask development server. `threaded=True` (v5.3.3)
stopped one slow request from blocking every other user, but it was
still the dev server: unbounded thread spawning, no request timeouts,
no graceful drain on restart.

v5.5.0 puts **gunicorn** in front. `run.py` is now a launcher, not a
server:

- **No SSL:** `os.execvp` gunicorn bound to the HTTP port. `run.py` is
  replaced by the process; systemd owns gunicorn directly and SIGTERM
  goes straight to it.
- **SSL:** gunicorn runs as a child process (`--certfile/--keyfile`,
  HTTPS port); `run.py` stays as the parent, runs the HTTP→HTTPS 301
  redirect (`jen/httpredirect.py`, stdlib only) on its main thread, and
  forwards SIGTERM/SIGINT to gunicorn. gunicorn can only terminate TLS
  process-wide, so the plain-HTTP redirect genuinely can't share its
  process — hence the split. A `systemctl restart jen` now drains
  in-flight requests (gunicorn `--graceful-timeout 30`,
  `jen.service` `TimeoutStopSec=40`) instead of cutting them.

**Single worker, many threads.** `--workers 1 --threads N` (N =
`[server] threads`, default 8, Settings → System). Jen is
I/O-bound — DB, Kea Control Agent API, SSH — not CPU-bound, so threads
carry the concurrency fine. `-w 1` is also load-bearing for correctness:
the backup scheduler and the `check_alerts` loop are **single-process**
background work. They were started by `create_app()` before v5.5.0 —
which would have run them once per gunicorn worker. Now the factory only
builds the app; `jen/wsgi.py` (imported once by the single worker) calls
`jen.services.background.start_background_workers()`. A multi-worker
gunicorn would reopen the "scheduler runs N times, alerts fire N times"
problem and is deliberately not offered — that's a separate project
needing a dedicated worker process or a distributed lock.

**Werkzeug fallback.** If gunicorn can't be imported or spawned — a
botched dependency install, a non-Linux dev box — `run.py` logs a
CRITICAL and falls back to the old werkzeug path (which then starts the
background workers itself). This is a safety net so the console never
goes dark on a bad update; it is not a supported way to run in
production, and it says so, loudly, in the log on every start.

**Telling systemd apart from Docker and a dev checkout (v5.67.0-beta.6,
Q118).** `jen/services/runtime.py::deployment() -> "systemd" | "docker"
| "dev"` is the single place that question is ever answered —
`/.dockerenv` for a container; otherwise the rendered unit's own
`Environment=JEN_SERVICE_MANAGER=systemd` line, or (its fallback,
covering a unit rendered before this release or a hand-written one from
`docs/manual-install.md`) `INVOCATION_ID`, which systemd sets for every
unit it starts, for systemd; dev otherwise. It deliberately never reads
`JEN_ROOT`: v5.67.0-beta.2's relocatable install made the rendered unit
set `JEN_ROOT` on every production install too, which broke the three
places that used to infer deployment from it —
`jen.services.plugins.is_systemd_host()` (now a one-line wrapper around
`deployment()`), `jen.services.content.content_dir_incomplete()`, and
`jen/__init__.py`'s venv-migration check — each silently treating a real
systemd host as a dev/Docker checkout from v5.67.0-beta.2 through
beta.5: no Update or Restart control on Settings → System, plugin
installs routed onto the in-process path meant for Docker, and a
genuinely incomplete data directory never flagged. See
`docs/troubleshooting.md`'s entry for the affected betas and the manual
way out for a box already stuck on one of them.

**venv + transactional self-update (v5.8.0).** Two paired changes to how
Jen's code and dependencies land on bare metal.

*The venv.* Jen's Python dependencies live in a virtualenv, not system
site-packages — no more `pip --break-system-packages`. As of **v5.14.0**
each release gets its **own** venv at `releases/<X.Y.Z>/venv`, built for
exactly that release's `requirements.txt`; `jen.service` runs
`/opt/jen/current/venv/bin/python /opt/jen/current/app/run.py`. `run.py`
still carries a re-exec shim (it prefers `<run.py dir>/../venv`, then the
flat `/opt/jen/venv`) as a safety net for a still-flat box and for
Docker, but on a versioned box the unit already names the right
interpreter. Pre-5.14 the venv was the single flat `/opt/jen/venv` and
the unit ran `/usr/bin/python3 /opt/jen/run.py`.

The venv is **`root:root`** — the `www-data` service account reads and
executes the interpreter and site-packages but never writes them (it's
byte-compiled as root at install time so there's no lazy `.pyc` write).
A writable venv would be a persistence foothold for a compromised
`www-data`: swap a package's code and Jen runs it on every restart. Only
`install.sh` and the root self-updater modify it. Docker doesn't use a
venv at all — the container is the isolation — and reaches the app
through the same `JEN_ROOT` fallback.

*The transactional updater.* `jen-update-root.py` was
*replace-then-try-deps*: overwrite `/opt/jen`, then `pip` non-fatally,
then restart — which silently shipped a half-updated app if a release
genuinely needed a new library. As of **v5.14.0** it builds the whole
release under `releases/<X.Y.Z>.staging-<ts>/` (extract the tarball into
`app/`, build `venv/`, `pip`, compile, import-check) and the install is
`os.rename()` of the staging dir into place plus an `os.replace()` of the
`/opt/jen/current` relative symlink — atomic on POSIX. **Any failure**
flips the symlink back to the previous release (its directory was never
touched, so it is its own rollback — no snapshot/restore of the app tree
at all) and restarts. The out-of-tree files an update replaces
(`jen.service`, `/etc/sudoers.d/jen`, the updater itself,
`jen-update.service`) are still snapshotted and restored, so a bad unit
file can't survive the rollback. The per-release venv finally makes the
rollback a **true point-in-time revert** — the old release's venv is
exactly the dependencies it shipped with.

The first run on a still-flat box ("migration run" — no `current` symlink
yet) keeps `snapshot_install()` / `restore_snapshot()` for exactly that
one case: it snapshots the flat tree, builds the versioned layout, and on
success removes the flat `jen/ run.py templates/ static/ plugins/ venv/`.
`sudo ./install.sh` does the same migration immediately.

Two small deliberate choices worth stating: `/api/v1/health` is
**unauthenticated** (its body is Jen's version alone, since v5.65.12 —
Kea's state and the subnet count moved to the key-gated `/api/v1/health/kea`)
and the updater's post-restart version confirmation depends on it; and the
snapshot copies symlinks *as* symlinks (`copytree(symlinks=True)`) —
v5.8.4, after a stray dangling `templates/templates` link from an old
install made every snapshot raise before the swap.

The venv build (`_build_release_venv()`, pre-5.14 `ensure_venv()`)
requires a venv with a *working `pip`* (a half-built venv from a failed
`python3 -m venv` is wiped and rebuilt), and — running as root already —
`apt-get install`s `python3-venv` (v5.8.3: `apt-get update` + one more
retry on a box with stale indices; from 7.4.3 with `--no-remove`, so apt stops instead of removing a package to make room: INSTALL-001). Because the venv build now happens
against a brand-new staging path, a failure there aborts the update with
nothing touched. The post-restart health-check timeout is 90s (was 45),
overridable via `[server] update_health_timeout`. The health and version
probes talk to the app's real port — HTTPS directly when certs are
present — and neither follows redirects nor verifies TLS on the loopback
call, so an SSL install with a hostname cert isn't mistaken for a dead
one (v5.8.2 chased `jen/httpredirect.py`'s 301 into a failing TLS
handshake and rolled back healthy HTTPS upgrades).

**The 5.13.0 → 5.14.0 transition.** The updater already deployed on a
5.13.x box is the flat one; it installs the 5.14.0 tarball — the new
`jen.service` included — but has no `current` symlink, so the new unit
can't start. That box fails the health check and **cleanly rolls back to
5.13.0**. Operators take 5.14.0 with `sudo ./install.sh` once (it builds
the versioned layout and removes the flat leftovers); every in-app update
from 5.14.0 onward is the atomic-symlink path.

**Still not offered:** a reverse proxy is not required and not
configured by the installer. Terminating TLS in nginx/caddy and running
gunicorn HTTP-only behind it is a valid deployment, just not the
default — the default keeps the "one `install.sh` and done" story.

**The investigation-logging sweep (v5.68.0-beta.3, Q138).** One APScheduler job
(`jen_investigation_sweep`, every minute, `max_instances=1`, started with the other two by
`scheduler.start_scheduler()` and so single-process like them) restores any expired investigation-logging
marker. Its cheap path reads only a settings index of what this Jen knows is on; every tenth run it also reads
every SSH server's config (the helper's `read-config`) to restore an expired marker nobody indexed — the marker
lives in the Kea config itself, so a restored database or a second Jen leaves nothing stranded — and to adopt a
live one so the banners show it. A restore that fails stays indexed with its error (the Health row reads that,
never SSH at render time) and is retried the next minute.

**Its state machine (v5.68.0-beta.9, Q144).** Putting a log level back is two steps that fail on their own: the FILE (the
`loggers` entry and its marker, written through `apply_change`) and the DAEMON (which has to re-read it - `config-reload`, else a
restart). An index entry carries `file` ("debug" | "restored"), `daemon` ("debug" | "restored" | "unknown") and `pending` (the daemon
step still owed), and is dropped only when file AND daemon are both restored. That closes a hole the first version had: a restore whose
reload was refused and whose restart failed had already cleaned the file, so the next minute's change set found no marker, reported
"nothing" - which meant "done" - and forgot a daemon still at DEBUG 55. Now a "nothing" with a daemon step owed runs the step, and a
half-finished restore is retried by the sweep even before its time is up. The enable side mirrors it: `turn_on` saves the entry as soon
as the file is written (writing it took responsibility for it), BEFORE the daemon is asked, and on a failed daemon step puts the file
straight back through the change set - or, if that fails too, keeps the entry so the sweep finishes it. A server removed from Jen while
its entry exists is not dropped: the entry is kept (with the server's name, SSH host and config path) and marked removed, the Health
row fails with the by-hand restore, and the settings forms that would stop Jen reaching a server refuse until `turn_off` has
succeeded. An admin who restored such a server by hand tells Jen so with one button on the Servers page. Adopting a marker the sweep
did not index, and a refused removal, each write an audit row. **The damaged state (v5.68.0-beta.14, Q149).** An entry whose marker lost its
`restore` object carries `marker_invalid` (and the Config history revision to start from). It is set by whichever sees the marker first - the restore step
when it is due, or the full scan (every tenth run) the minute it reads one, even with an hour to go - and cleared when a later scan finds the marker
readable again. Nothing in this state writes to the Kea host: the DEBUG stays exactly as it is until a person puts it back and presses Forget, which
re-reads the config and refuses while any `jen-investigation` marker is still in it.

**Observed, never inferred (v5.68.0-beta.23, Q158).** The machine above was corrected six times at the level of ACKNOWLEDGMENTS (what a call returned), and each correction left a case where the acknowledgment and the truth differ. The sharpest: Kea APPLIES a `config-reload` and its HTTP reply is lost; the reply looks like a refusal (`kea_command` gives a refusal, a connection failure and a timeout the same shape), `turn_on` reverted the file and dropped the entry, and the daemon stayed at DEBUG 55 with no file marker and no entry - the full scan read only the FILE, so nothing would ever restore it. Kea answers the question directly: `config-get` returns the RUNNING daemon's `Dhcp4.loggers` with severity, debuglevel and `user-context` (proven on Kea 3.0.3 / 3.2.0 / 3.3.1 by `tests/kea_compat/test_log_levels.py`, which now ASSERTS it after the reload and after the restore). `daemon_logger(server)` reads it; `observe(server, entry)` sets `entry["daemon"]` from it - **debug** (DEBUG with the `jen-investigation` marker), **restored** (the severity/debuglevel the marker's `restore` object names - the object is kept on the entry, since the file's marker is gone once the file is restored - or the logger absent when Jen created it; a key the original did not have is judged as 'not the investigation value'), **other** (anything else, said so), **unknown** (the API did not answer: nothing is inferred) - and stamps `observed_at` and what it `seen`. It runs after EVERY reload and restart in `turn_on`, `turn_off`, `_restore` and the sweep (a restart is given up to `OBSERVE_AFTER_RESTART_S` for the daemon's control socket to come back). **The one rule: an entry is dropped when the file is restored AND the daemon was SEEN restored.** Anything else keeps it, `pending`, and the Health row says the daemon is *unconfirmed since <observed_at>* (or what it was seen at). Consequences: (a) `turn_on` with an unconfirmed reload reverts the file WITHOUT a restart and then observes - restored: dropped, 'not activated'; debug: kept (file restored, daemon debug, reload owed) and the sweep finishes it; unobservable: kept as unknown; a reload that said ok but cannot be read back is on and *unconfirmed* (Health warns) until a later sweep sees it; (b) a refused reload in a restore path is first checked by looking - a daemon already seen restored is not restarted (`_daemon_step(verify=...)`); a daemon that cannot be seen is not reloaded or restarted on a guess by the sweep (a restart a minute of a daemon Jen cannot see is not a fix) - a person pressing Turn off, or an entry last SEEN at DEBUG, still gets the documented restart once; (c) the full scan observes every SSH server's daemon as well as its file, and a running logger at DEBUG carrying the marker with no entry and a clean file is adopted and restored by reload then restart - closing the 'file restored, daemon DEBUG, no entry' state whatever caused it; (d) the writes that are checked: `_save`/`_put`/`_drop` return whether the write was STORED (from `set_global_setting`'s bool), and these callers act on it - `turn_on` does not ask the daemon when the pending entry was not stored (it reverts the file and says Jen could not record it), turns logging off again at once when the write after activation fails, and `_did_not_take` (every write after a lost reply) says "Jen could not record this; the ten-minute scan reads Kea's running logger and finishes it" when one fails; a `_drop` that fails leaves the entry for the next sweep to observe and drop; the orphan flag and the two adoption writes log a warning; and the cheap sweep block never clears `pending` for an entry whose STORED `file` disagrees with the file it reads back (it sets `file=restored` instead, and the restore path finishes it next minute). Six layers: live (the daemon, observed), persisted (the entry, write checked), derived (Health 'unconfirmed'), restored (the sweep, observing), delivered/exported (not applicable) - each tested through a fake daemon that can apply a reload and lose the reply (`reload_applied_but_lost`), answer `config-get` from what it LOADED, go silent (`api_silent`) and make the database refuse each persistence point (`db_fails`).

**The daemon step is bounded, and some observations are for a person (v5.68.0-beta.23, fixup 4 after Fable's audit of the pushed tree).** (F1) The restore's "nothing" branch skipped the daemon step only for `unknown`; a daemon seen at neither level (`other`) or at DEBUG that never took the reload fell through to a reload EVERY sweep and, whenever the reload was refused or lost (or the daemon had no `config-reload`), a RESTART every sweep - no counter, `turn_off` repeating it, `forget` refusing it, every other server's turn-on refused meanwhile. Now: a daemon seen at **`other`** after the file is restored is **left alone** - no reload, no restart, Health fails with the by-hand text (`hand_text`, `by_hand_running`), and `forget` is allowed after a fresh observation; a daemon seen at **`debug`** gets `RELOAD_TRIES` (3) reloads (`entry["reload_tries"]`), then ONE restart per entry (`entry["restarted"]`, counted whether or not the unit restarted), then nothing: Health fails "Jen reloaded 3 times and restarted once; Kea is still at DEBUG 55 - restore it by hand" with the host and file. The first restore (the call that wrote the file back) may still fall back to the restart at once when Kea refuses the reload - the documented behavior of Turn off and the expiry, once. (F2) `turn_on`'s restart branch kept the entry and answered ok=True for a daemon seen at neither level; a daemon at a third level did not take the file, so it reverts like the reload branch (no second restart) and keeps the entry, left alone. (F3) A reload or restart that SUCCEEDED and a daemon seen at its ORIGINAL level is a **contradiction**, not a refusal - the daemon that read the DEBUG file cannot show the original level, so the API answers for a different Kea than SSH edits (`api_url` and `ssh_host` are never cross-checked): the file is reverted, the entry is kept (`contradiction`, daemon `other`, "the daemon Kea's API answers for is not running the file Jen wrote"), Health fails naming both settings and the Kea on `ssh_host` that was restarted on the DEBUG file, and Settings → Kea warns (never refuses) on save when the API host and the SSH host resolve to different addresses (`auth.api_ssh_mismatch`; an SSH jump host or a VIP is legitimate). (F5) `forget` observes first: it refuses while the running Kea is seen at investigation DEBUG, accepts an entry seen at `other` (or unconfirmable for over an hour after its deadline) after a fresh look and a check that the file carries no marker, and writes the audit row only when `_drop` returned True. (F6) A file at DEBUG whose daemon was SEEN restored (`not_loaded`) is a Health warn, not "on".

**"debug" means DEBUG 55, and an unreadable index fails closed (v5.68.0-beta.24, Q159).** (1) `observe` classified a running logger as **debug** when it was at DEBUG and carried the marker, whatever its debuglevel; the predicate for the investigation level (`_at_investigation_level`: DEBUG AND debuglevel 55, an integer - the string "55" is not 55) existed and the classification did not use it, so a logger a person had left at DEBUG 0 or DEBUG 30 under the marker was reported as investigation logging active (turn-on said success, cleared `pending`, Health said "on"). Only DEBUG/55 with the marker is **debug** now; the same predicate decides the full scan's adoption; a DEBUG logger with the marker at any other level is **other**, with `seen` = "DEBUG at debuglevel N, not 55" (so it is left alone and reported, like any other third level). `INVESTIGATION_SEVERITY` is compared in exactly three functions - `_at_investigation_level`, `_is_original`, `_describe` - and a source test pins that. (3) `_record()` read a stored value that was not a JSON object with a `servers` object (malformed JSON, a list, a string, an object without `servers`) as an EMPTY index, so the one-server rule allowed a second session, the next write overwrote the damaged value, and only the ten-minute scan could rediscover a running DEBUG. It returns `{servers, damaged, raw}` now: `turn_on` refuses while `damaged` ("see Health"), the Health row fails naming the `investigation_logging` setting, `_save` copies a damaged value to `investigation_logging.damaged` (once - an existing copy is never replaced) BEFORE it writes, and refuses to overwrite at all if that copy cannot be stored; the full scan rebuilds the record from the servers it reads (adopting what runs DEBUG) and, when every server was read, replaces the damaged value - a scan that could not read a server leaves it damaged, since that server may be the one at DEBUG. Six layers: live (observe) and the scan (adoption) share one predicate; persisted (the record's three states: empty, valid, damaged); derived (Health); each tested.

**Explain discloses every server it could not read, the pool follows the servers, and the HA probes sit inside the budget (v5.68.0-beta.24, Q159).** (2) `read_log` kept `problem` (an SSH failure, a missing helper, a missing log, a failed read) only when NO complete exchange was found; with one, the failing server was dropped without a word and the tab showed A's exchange and said nothing of B, which may hold a newer one. The view now carries `read_failures: [{server, reason}]` whenever a server failed, an exchange from another server or not - a FIXED phrase per code ("SSH failed", "the helper is missing", "the log is missing", "the read failed", "no SSH host is configured"), never the exception text, which can carry a host or a path - separate from `not_checked` (the deadline) and a server that answered without naming the client (not a failure). `kea_host.tail_log` marks an SSH-level failure (`transport`) so the phrase can say so. The tab prints "The exchange shown came from A. B could not be checked (SSH failed), so a newer exchange may exist there."; a view with a failure is kept for `log_tail.TTL_S`, not 30 s, so a recovery shows up. (4) `_pool(n)` was sized once at first use. A pool smaller than `max(EVIDENCE_WORKERS, 2 x servers)` (a probe and a tail each) is now REPLACED by a larger one, capped at `EVIDENCE_WORKERS_MAX` (16), and the old one is `shutdown(wait=False)` - its running reads finish on their own threads and their futures were already handed out; it never shrinks. (5) The HA probes that order the servers ran sequentially BEFORE the 20 s deadline was taken: N unreachable Control Agents cost 10 s each on top of it. The deadline is taken first; every SSH server's tail is submitted at once and the probes run on the same pool with their own slice, `HA_PROBE_BUDGET_S` (5 s) of the budget. A server whose probe did not answer in time is ordered after the ones that did, in configured order; the view carries `ha_order: "partial"` (some did not answer) or `"unknown"` (none did - configured order) and the tab notes "HA order not determined; servers read in configured order"; the 30 s memo keeps whatever was learned. Measured on a 0.5 s probe slice and a 2.0 s budget (`tests/test_kea_log_transactions.py::TestTheHaProbesSitInsideTheBudget`): two unreachable APIs 0.50 s, four unreachable APIs 0.52 s, a warm memo 0.00 s, a cold memo with every probe answering 0.00 s, a slow (0.3 s) API 0.31 s, every probe hung and every read succeeding 0.52 s - never the sum of the probe timeouts.

**A damaged index is rebuilt in a separate phase that writes nothing until every server was examined (v5.68.0-beta.25, Q160).** beta.24 rebuilt a damaged `investigation_logging` record inside the ordinary full scan: every discovery was written at once (`_put` -> `_save`), and the first write cleared the damaged flag. One adopted server plus one unreadable server therefore left the index healthy with ONE entry, and the unreadable server may be the one at DEBUG 55; and a clean file whose running daemon could not be read ended the scan with no error and replaced the damaged value with an empty record - the "file restored, daemon DEBUG" state Q158 exists to catch. Now, while `_record()["damaged"]` the sweep does ONLY `_recover` and returns - no restores, no cheap-path observation, no orphan marking (they run on the next minute's sweep, once the record is healthy; damaged is a stop). `_recovery_candidates` reads EVERY SSH server's config file AND running daemon (`read_config_versioned`, `daemon_logger`) into an in-memory candidate (`observe_from`, the classification `observe` shares, applied to the logger already read): a marker in the file becomes an entry (a damaged marker is flagged `marker_invalid`), a clean file whose daemon runs DEBUG 55 under the marker becomes an entry with the daemon step owed (the next sweep asks for it), and a server whose config OR daemon could not be read is a PROBLEM. With any problem nothing is written - the record stays damaged, turn-on and turn-off stay refused, and the Health row (`_recovery_status`: when, what could not be examined, whether it was rebuilt) names the server; with none, ONE `_save` stores the candidate after keeping the old value in `investigation_logging.damaged`. `_put` and `_drop` refuse a damaged record (a damaged record is never written piecemeal), and `run_sweep_job` runs the full read on EVERY tick while damaged, not every tenth. Item 4 of the same review: `_record` validated only the outer shape, so `{"servers": {"2": {}}}` or `{"servers": {"2": null}}` read as healthy and `turn_on`'s `others = [e["name"] ...]` raised; `_valid_entry` checks every entry (a dict with a string `name` and `until`, `file` in debug/restored, `daemon` in debug/restored/other/unknown, `pending` in none/reload/restart, every other field absent or of the type `_entry_for` / `observe` write) and an entry that fails marks the record damaged, with the failing server ids in `bad`. Six layers: live (the examination), persisted (one write, the old value kept), derived (Health), restored (the next sweep), each tested against the STORED value.

**Explain keys its servers by id, never by object (v5.68.0-beta.25, Q160).** `read_log` keyed its log-read futures by `id(server)` over the CURRENT `KEA_SERVERS`, while `_evidence_plan` returned the 30-second memo's list - the dict objects of up to half a minute ago. After any configuration reload that rebuilt the server dicts with the same ids, `pending[id(server)]` raised `KeyError` and the Explain tab failed; the HA probes had the same keying. A server is now identified by `_server_key` (its id as text). The memo stores `(time, signature, ordered KEYS, ha_order)` where the signature is `(id, api_url, ssh_host)` per server: a changed address under the same id invalidates it, and a hit REBUILDS the ordered list from the servers as configured now (keys no longer configured drop out; servers the memo has never seen follow in configured order). Futures and probes are keyed by `_server_key`; a server in the plan with no submitted future is reported as not checked, never an exception. Tested by replacing the dict objects behind a warm memo (no exception, the CURRENT objects are tailed), by changing an SSH host under the same id, by adding and removing servers (order and pool follow), by two reads overlapping a configuration change, and by a source test that nothing in the module uses `id(obj)` as a key.

**An unreadable record is never evidence of anything (v5.68.0-beta.26, Q161).** The rule, stated once: *a record of investigation logging that cannot be read does not say that no session exists.* beta.24 made the record `damaged` and applied that to the readers the spec named - turn-on, turn-off, the sweep, Health - but not to all of them: `blocking_removal` read `_record()["servers"]`, got the empty map of a damaged record, and let Settings remove a Kea server that was at DEBUG 55, and with it the only way to put it back; and the rebuild never asked whether "every server" was none, so with no SSH server configured a successful rebuild of nothing replaced the damaged value with an empty healthy record. Now: **removal** is refused while the record is damaged (`blocking_removal` returns a `damaged_record` entry per wanted id; `removal_refusal` audits "removal refused while Jen's record of investigation logging is unreadable" and says to repair the record first; both settings routes - primary SSH and the extra servers - already stopped on a non-empty refusal); **forget** declines a damaged record; and **`_recover` keeps the record damaged** when no SSH server is configured, and names every configured server without an `ssh_host` as a problem (a half-configured server holds the damaged state too). The one way out when nothing can be examined is a person's decision: `acknowledge_damaged` - an admin with access to every subnet, only while the record is damaged, only when the last rebuild recorded something it could not examine - keeps the raw value in `investigation_logging.damaged`, writes an EMPTY record, audits `INVESTIGATION_LOGGING_RECORD_ACKNOWLEDGED` with the problems and the actor, and clears the recovery status; its route is `POST /servers/investigation-logging/acknowledge-damaged`, and the Servers page shows the button (with a confirm that names what the person asserts: they have checked every Kea's kea-dhcp4 logger by hand and none is at investigation DEBUG) beside a banner whenever the record is unreadable. **Enforced by a source test over every reader** (`TestEveryReaderOfTheRecordHandlesDamaged`): it parses `investigation_logging.py`, finds every function that calls `_record()` (nine: `active`, `turn_on`, `turn_off`, `blocking_removal`, `forget`, `record_banner`, `acknowledge_damaged`, `sweep`, `run_sweep_job`), and requires each to test `damaged` before it uses `["servers"]` or to be on a short read-only allowlist with a reason (`active` renders and decides nothing); it checks that Health's row tests it, that no route or other module reads the record directly, and that every route that asks for a removal refusal stops on a non-empty answer. It was RED on beta.25's tree (`blocking_removal`, `forget`) and a new reader without a check now fails CI - the same closure as the whole-tree lease test of beta.17. **The entry validator checks meaning** (item 3): `until` must parse (`_parse_until`; an unreadable one reads as "due now", so the sweep would have restored a live session), `restore`, when present, must satisfy `restore_problem`, `reload_tries` is 0..`RELOAD_TRIES`+1, and `file` and `daemon` are required unless the entry is the defined legacy shape (none of `observed_at`, `seen`, `reload_tries`, `restarted`, `contradiction` - an entry from before beta.9 / beta.23), which `_record` normalizes to `file=debug`, `daemon=debug`, `pending=None` and says so once.

**One server snapshot per Explain request (v5.68.0-beta.26, Q161).** `read_log` read the server configuration, submitted the log reads, and then `_evidence_plan` read the configuration AGAIN to order them. A reload between the two with the same ids attached a result read from the OLD host to the NEW server's name and clock offset: wrong provenance, and no exception to say so. `read_log` now takes ONE snapshot of copies at the top of the request and passes it down: the tails that are submitted, the order the HA probes give (`_evidence_plan(deadline, servers)` never reads the configuration itself; its memo still holds ordered keys plus the `(id, api_url, ssh_host)` signature and rebuilds its list from the snapshot it is given), the names in the view and the clock offsets all come from that list. The view names the server as it was configured when the request began - the host whose log was read - and the next request takes a later snapshot. A source test pins that `extensions.KEA_SERVERS` is read at exactly one site in the module.

**A server's identity is not just its presence (v5.68.0-beta.27, Q162).** The removal guard (Q144) protects a server's PRESENCE: a server with an investigation-logging entry cannot be removed, or have its API URL or SSH host blanked. The same id pointed at a different Kea passed it - and then every later observation, reload and restore went to the NEW Kea, while the one that was at DEBUG 55 was left there with nothing that knew. `endpoint_change_refusal(server_id, proposed, actor)` protects the four fields that say WHICH Kea Jen reaches - `ssh_host`, `ssh_user`, `kea_conf`, `api_url` - and refuses (flash, no write, an `INVESTIGATION_LOGGING_ENDPOINT_CHANGE_REFUSED` audit row) while an entry exists for the server (any state, the log level on or a restore not finished) or the record is unreadable; a proposal may carry any subset, a blank config path is the default one, and credentials (`api_user`, `api_pass`, the SSH key) and the display name are NOT identity - they change nothing about which Kea is reached, and a wrong one is corrected by changing it back (Health shows the server unreachable meanwhile). (Superseded in v5.68.0-beta.28: the config writer asks the question for EVERY write, and no route calls this function - see "A server's identity is enforced where the writes go" below.) It was called from the three routes that could change them: `save_infra_kea` (the API URL), `save_infra_ssh` (host, user, config path, beside the existing removal check) and `save_extra_servers`, which also refuses OUTRIGHT a submitted id that appears twice, or one that is not configured but carries an SSH host (Jen's own page never sends either; the identity of a server is its id) before any comparison. Beta.27's source test required every `save_*` function that writes those sections to reference the guard; beta.28 replaced that list-of-routes test with whole-tree tests of the two choke points (`tests/test_identity_guard.py`), because the enumeration that followed found six writers, not three. **The acknowledgment and its audit row are one transaction (item 3).** `acknowledge_damaged` called `_save` and then `_audit`, and `user.audit` logs and returns on failure: the empty record could be committed with no durable record of who asserted what. `user.set_global_setting_and_audit` writes the setting and the `audit_log` row on ONE connection (the columns and the user/IP `audit()` resolves), commits once, invalidates the settings cache, and on any exception rolls both back, logs, and answers False. `acknowledge_damaged` re-reads the record under its lock (a second concurrent call sees it healthy and returns False), keeps the old value under `investigation_logging.damaged` first, and uses that one call; the status is cleared only on True, and the decision stays open (a retry can finish it) when it failed.

**A rebuilt entry is valid before it is written, and an unreadable deadline is treated as due now (v5.68.0-beta.27, Q162).** `_recovery_candidates` copied the marker's `until` into the rebuilt entry as it found it. A deadline that does not parse is rejected by `_valid_entry` (Q161), so the record `_recover` wrote read as damaged on the very next load and the recovery repeated for ever. Now each candidate goes through `_candidate_ready`: an `until` that `_parse_until` cannot read becomes the time of the rebuild with `deadline_malformed` set (a marker with no deadline at all already did), the restore object is kept, and the entry is DUE NOW - the ordinary restore finishes it on the next sweep, so an unreadable deadline is never read as "no deadline, leave it on"; then the candidate is validated, and one that still fails is a problem (the record stays unreadable, nothing is written). `_recover` asserts that every entry is valid again immediately before its one `_save`. The row carries `deadline_malformed`, and Health says "its marker's deadline was unreadable, so it was treated as due". A marker whose restore object is malformed keeps its established handling - a `marker_invalid` entry with the by-hand guidance, nothing changed - and does not block the rebuild.

**A server's identity is enforced where the writes go (v5.68.0-beta.28, Q164).** The invariant: *a Kea server with investigation state outstanding keeps the settings that say WHICH Kea Jen reaches for it* - `api_url`, `ssh_host`, `ssh_user`, `kea_conf` (`jen.config.IDENTITY_KEYS`) - and so does the GLOBAL `[kea] connection_mode`, which changes how EVERY server is reached. Beta.27 checked it in three routes; the six paths that write those keys (and the installer's `--configure`, which writes `[kea]` from outside the process) showed that a list of routes was never going to hold. `AppConfig._write_parser` is the one place every config write ends. Before the first byte it compares `identity_view(<the file on disk>)` with `identity_view(<the parser about to be written>)` - `{server id: its four values, "__mode__": ca|direct}`, built by `derive_kea_servers` so the view cannot disagree with what Jen reads - and, when they differ, puts the pair to every function registered with `register_identity_guard`; a non-empty answer raises `ConfigChangeRefused` and nothing is written. A guard that RAISES refuses too ("could not check" is not "nothing to protect"). `investigation_logging.identity_guard`, registered when its module is imported (and `create_app` imports it explicitly), refuses: any identity change while the record is unreadable or UNAVAILABLE; a mode change while ANY server has an entry; the removal of a server that has one; and a change to one of the four fields of a server that has one. A server being ADDED, a server with no entry, credentials and display names, the DHCPv6 and D2 URLs, and every other key are not its business, so the guard is not consulted for them at all. Each refusal writes an audit row (`INVESTIGATION_LOGGING_IDENTITY_CHANGE_REFUSED`, or `..._REMOVAL_REFUSED` for a removal). The routes carry no check of their own (`endpoint_change_refusal` is the same question put to the loaded servers, kept for tests and for a caller that wants the answer first); an app-level error handler turns `ConfigChangeRefused` into a flash and a redirect to the referring page (this host only; a JSON caller gets 409 with the sentence). The setup wizard's two writes are covered with no change to them. The two direct-socket routes are the exception that needs a line of their own: they restart the daemon on the Kea host BEFORE they write Jen's settings, so they call `app_config.preflight_identity_change(...)` - the same comparison and guards on a COPY, writing nothing - before the first remote write, and the setup route's whole sequence is refused untouched.

**The check and the write are one critical section (v5.68.0-beta.28, Q164).** A guard that read "no entry" and a write that committed afterward could interleave with `turn_on` recording an entry against the old identity. `jen.config.identity_lock` (an `RLock`) is therefore taken FIRST by every writer (`_serialized`: `identity_lock` -> `AppConfig._write_lock` -> the config file's `flock`) and by `turn_on` for the whole of its work (investigation's own `_lock` -> `identity_lock`); the guard takes none of them - it reads only the settings - so the order is a total order and cannot deadlock. Whichever of the two comes second sees the other's result: a save behind a running turn-on is refused (the entry now exists), and a turn-on behind a save re-reads the server it was handed and refuses when the identity it was given is stale (otherwise it would edit one Kea's file and record another). The cost is that a save of ANY config key waits for a running turn-on (seconds: its SSH round trips). `tests/test_identity_guard.py::TestTheRaceBetweenASaveAndTurnOn` runs both orderings with barriers. What this cannot cover: the installer's `install.sh --configure` is another process and cannot consult the record (it takes the same `flock`, so it cannot interleave with a write, but it can write `[kea]` while an entry exists) - the admin guide says not to run it while investigation logging is on, and it changes `[kea]` and `[kea_ssh]` only when an answers file says so.

**The Kea file has one choke point too (v5.68.0-beta.28, Q164).** The marker that says what investigation logging put in `kea-dhcp4.conf`, and how to undo it, lives in that file - and three writers that are not investigation logging each wrote a candidate config over it: the config-history restore (`servers.py`), the import push (`subnets.py`) and Author Kea Config (`authoring.py`). The marker went, the daemon stayed at DEBUG 55, and the entry that was supposed to put it back had nothing left to find. Every dhcp4 write passes `kea_host.apply_config`, so the question is asked there, before anything is sent: `investigation_logging.file_write_refusal(server, cfg)` refuses (`{"ok": False, "code": "investigation-on", "via": "guard"}`, an `INVESTIGATION_LOGGING_FILE_WRITE_REFUSED` audit row) a candidate WITHOUT the marker when the server's entry says the file still carries it, and every dhcp4 write while the record is unreadable or unavailable (Jen cannot tell whether the server has an entry). A candidate that keeps the marker - an ordinary subnet or option edit starts from the config it just read - is untouched; so is a server with no entry, a restore not yet finished (the file is already clean), and every service but dhcp4. The one way past it is `kea_host.investigation_writer()`, a per-thread flag set by a context manager that wraps EVERY `apply_change` call in `investigation_logging.py` (turn on, the deadline move, turn off, the sweep's restore, the undo of an activation; a source test counts them). `kea_changeset` reports a refused target like any failed apply - nothing is written to it, and a target already committed is put back - and the three routes show `detail` through their existing failure paths. What this cannot cover: someone editing the file on the Kea host; the sweep's ten-minute scan still finds a marker nobody indexed and one that is gone.

**The model test, and what its first 500 seeds found (v5.68.0-beta.28, Q163).** Every test of this subsystem was a path test - it checked the sequence its Q named - and six reviews in a row composed one nobody had. `tests/test_investigation_model.py` states the invariants once and checks them after EVERY step of a seeded random walk over every operation (turn on and off, both kinds of sweep, the scheduler job, forget, the acknowledgment, removal, identity changes and the direct-socket pair through the REAL `AppConfig` writer, a non-investigation write of the Kea file through the REAL change set and `apply_config`, the views) and every fault (a reload applied with its reply lost, a silent API, a reload or restart that is ignored or fails, a write that fails, a rollback that fails, an API that answers for another daemon, a database that refuses writes or cannot be read, a record replaced by garbage or given a bad entry, a person hand-editing the file, reloading by hand or removing a server from `jen.config`, the clock stepping backwards). Nine invariants: I1 a Kea at investigation DEBUG always has a stored entry responsible for it; I2 the record is valid or damaged, and a damaged value is kept before anything overwrites it; I3 the daemon step is bounded (a turn-on of a daemon that lists `config-reload` never restarts it; the sweep spends at most one restore attempt and `RELOAD_TRIES` reloads per entry); I4 a server with outstanding state keeps its identity, and every attempted change was refused; I5 every mutation is audited exactly when it happened; I6 an unreadable record refuses everything; I7 an entry disappears only for a daemon that was seen restored; I8 the marker leaves a Kea file only inside `investigation_writer()`; I9 an unavailable settings table is refused. The windows the code documents are modeled, not hidden: while the database refused a write, an API lied or a Kea has just come into scope, I1 and I3 are relaxed until the next healthy full scan - and must then hold. The first 500-seed run over beta.27 + Q164 found three defects in code nobody had touched in this Q (numbered (1) to (3) below): (1) a daemon with no `config-reload` is restored by a restart folded into the change set, and a restart that fails is rolled back and the entry stays due - the sweep repeated it every minute (two restarts a minute of a unit that will not start); the restore's restart is now spent once per entry (`restore_restarted`, separate from `restarted`, which a turn-on's restart also sets), the file is then restored WITHOUT a restart and the row says a person has to act. (2) An entry was acted on through whichever server now had its id: a server removed by hand-editing `jen.config` and the next one added are usually given the same number, and the entry for the first Kea was restored through the second - no marker there, so it was "seen restored" and dropped while the first stayed at DEBUG 55 - and a server that came back never lost the `removed` flag the sweep set while it was gone, so neither guard protected it. `_entry_matches` compares the entry's SSH host and config path with the server the id names: the same Kea back resumes its entry (an audit row), a different one leaves it orphaned, said so, and nothing is done through it; in the minute before the next sweep the identity guard refuses an ADDITION under the number of a live entry for a different Kea, and turn-on and turn-off refuse a server the entry is not about (turn-on would otherwise have written a fresh entry over it). (3) Turn-on replaced an entry flagged `contradiction`, `marker_invalid` or with its restore owed by a fresh one, which the same lying observation judged "restored" and dropped while the Kea stayed at DEBUG; an unfinished entry is now finished or forgotten before logging is turned on again. Accepted and named, not closed: a Kea no server of Jen's reaches any more cannot be found by a rebuilt record (the old value is kept), and a marker no entry knows can be erased by a restore, an import or Author Kea Config in the minutes before the ten-minute scan finds it. The walk's power was checked by mutation (each guard removed in turn; five of six are caught inside the 40 CI seeds) and each of the six historical P1s is a hand-written sequence that fails on the release it was found in.

**Unavailable is not empty (v5.68.0-beta.28, Q164).** `get_global_setting` answers its DEFAULT until the settings table has been read once, so on a cold start with the Jen database down the investigation record read as `{}` with `damaged=False`: "unavailable" read as "empty" - exactly the shape of the beta.24 and beta.26 defects, one layer down. `_record()` now asks `settings_ever_loaded()` AFTER its read (a cold start with the database up loads the table inside that very call) and answers `{servers: {}, damaged: True, unavailable: True}`; every existing `damaged` check therefore refuses, `_save` writes nothing (there is no value to keep and nothing that may be overwritten), the recovery says *Jen's settings could not be read (its database is unavailable)* and stops, an acknowledgment is impossible, and Health says what to fix. The Q161 source test over every reader is unchanged - the new state is a flavor of damaged, which is why that test did not need to know it.

**The guarantee moved to the host (v5.68.0-beta.29, Q165).** Everything above this paragraph is how JEN keeps its record true, and each rule in it was a statement about Jen. The
property the feature is FOR - *a DEBUG 55 logger does not outlive its deadline* - is now the Kea host's, not Jen's: when logging goes on, `jen-kea-helper investigation-arm`
(section 3.3) writes the deadline and the original level into a root-owned state file and starts a systemd timer, and at the deadline (within the timer's 60 s) the host puts the
logger back and tells the daemon, **whether or not Jen is running, its database readable, its config pointing at this Kea, its record intact or its marker still in the file.**
What Jen's index, marker, sweep and observation are now: bookkeeping and display (the banners, the Servers page, the Health row, the audit trail), the way a person turns it off
early (`investigation-disarm`), and the fallback that restores through Jen's own file write when the host cannot (an entry from before build 15 is armed by the first sweep that
sees it). **A new investigation state on Jen's side is display and is held to that**: the walk's I10 (`tests/test_investigation_model.py`) states the guarantee once - after EVERY
step, a daemon the host was armed for is never at DEBUG 55 more than 120 s past the deadline in its own marker - and checks it in walks where Jen's database is unavailable or
holds garbage, an identity was changed under an entry, and Jen stops running a third of the way through; it goes red the moment the walk's `HostTimer` actor (which fires every
host's timer every 60 s of the walk's clock, from Jen's point of view out of nowhere) is taken away. The one excuse it allows is the host itself failing - its `-t` refuses the
restored config, the daemon ignores SIGHUP and cannot be restarted - and then the host's state file must SAY so (`last_error`, shown on the Health row). Three edges beta.28 left
are closed with it: `install.sh --configure` lists any change to which Kea Jen reaches (`tools/config_merge.py --identity-diff`) and refuses it without `--change-endpoints` (a
bash-level guard that needs no database and no running Jen); `file_write_refusal` refuses a candidate whose marker carries a different `restore` or `until` than the entry (compared,
not validated) and finds the entry by the Kea it is about, not only by server number; the two direct-socket routes run under `identity_lock` from their first line (`turn_on`
waits behind them) and a refusal after the remote change takes the socket out again / puts it back and restarts the daemon, or names the partial state.

**Early access, and what the opt-in gates (v5.68.0-beta.30, Q167).** Nine reviews in a row found their P1 in this one subsystem - a diagnostic button - while the rest of the release drew none since beta.20. The subsystem is therefore OPT-IN: the settings key `investigation_logging_enabled` (default off, a superadmin toggle under Settings -> Kea) gates exactly one thing - *turning logging on*: the buttons on Trace and Servers (`investigation_controls`), the route's `on` action and `investigation_logging.turn_on`. Everything that restores, shows or ends a session is never gated: `turn_off`, the sweep, `forget`, `acknowledge`, Health, the banners and the host's own timer - a session that exists is always restored. A source test (`tests/test_investigation_host.py::TestInvestigationLoggingIsOptIn`) pins that `enabled()` is read by `turn_on` alone in the service and lists the only other files that mention the switch. The same beta closes the five findings of beta.29's review: the host verifies its reload from Kea's own log (INV-007), never overwrites an unresolved record (INV-008), reports and re-asserts its timer, exits 1 on a failed restore, and the Kea-file guard refuses a malformed candidate marker. Jen records the host's unresolved session it does not recognize as `host_conflict` (Health fails, `turn_on` refuses, nothing is overwritten), asks the helper to start a stopped timer every sweep and counts the sweeps it stayed down (`timer_down`: warn, then fail at three), and shows `needs_hand`.

**The Problems sweep (v5.68.0-beta.5, Q140).** The second core scheduler job this round added
(`jen_client_problems_sweep`, every five minutes, `max_instances=1`, `coalesce`, single-process like the first two) reads each SSH server's
DHCPv4 log through `kea_host.tail_log` with `helper_only=True` - the helper's bounded `tail-log`, never the legacy `sudo tail`, which
cannot serve 1000 lines and would pass a partial log off as a complete one - and the lease database, and upserts `client_problems`.
It adds no helper op and no sudo line. Because the sweep and the web threads are one process, its per-server watermark and its
lock need no cross-process coordination; a second Jen against the same database would double-count lines and is not a supported
shape. The page, the lazy answer and the dashboard widget are diagnostic surfaces (`@diagnostic_surface`, a row each in the
authorization matrix): every read is filtered by `add_subnet_restriction` on the row's own `subnet_id`, so a row with no subnet is
for callers who may see every subnet, as in section 2.

**What the Problems sweep may and may not infer (v5.68.0-beta.9, Q144).** A log line is evidence about ONE moment, and the sweep
reads it as that. A row's subnet is where the event itself says - the subnet its address is in, else the subnet Kea selected for the
very transaction (a DEBUG line sharing the event's transaction id) - and never where the client is now, which would show a NAK from
one subnet to a user of the subnet the client has since moved to; a row with no subnet is for callers who may see every subnet, and an
alert about it (`alerts.SCOPED_ALERT_TYPES`) fails closed for a channel that has a subnet scope. A DNS-update failure, whose line names
no client, is attributed to the allocation nearest BEFORE it in the log (the same transaction when the line carries one), never to
whoever holds the address last. `first_seen` and `last_seen` are the events' own times: Kea writes its log in the host's local time, so
the sweep measures the host's offset from UTC against the lease database (the newest allocation lines against the lease rows'
`expire`, to the nearest quarter hour), remembers it per server, and assumes UTC for a server that has shown it nothing - the Problems
page says which. The alert window is judged against now, a server's first read sets its watermark without alerting (a backlog is not
news), and `alerted_at` is set only when a channel actually took the alert: `alert_attempted_at` (migration 31) records every try and a
failing delivery is retried every half hour, not every five minutes and not never.

**The Problems sweep for DHCPv6 (7.4.0-beta.4, Q283).** While IPv6 is on, each server gets a second pass over kea-dhcp6's log (`log_tail.path_for(server, service="dhcp6")`, the same `tail_log` with `helper_only=True`: no helper op, no sudo line) and the sweep reads the IPv6 leases once through the door (`kea_store.lease6_page` and `reservations6` with `Scope.ALL`; no SQL of Kea's IPv6 tables outside the store). A DHCPv6 client is keyed by its DUID, never by a MAC (kea-dhcp6 prints no hardware address on most lines), and one packet, which is one DUID and one transaction id, is one event however many lines refuse it (`kea_log_trace6.problem_events6`). The family of a row is stored, not guessed: `client_problems.duid` is NULL on a DHCPv4 row and a string on a DHCPv6 one (migration 47), every statement of the sweep that names a client names its MAC and its DUID together, and each family's pass resolves its own rows only. Because IPv6 subnet ids are a numbering of their own, `add_subnet_restriction` on the row's `subnet_id` would have shown the rows of IPv6 subnet 2 to an account that holds IPv4 subnet 2: the two readers of the table (the page and the dashboard widget) both take their filter from `client_problems.scope_clause`, which judges DHCPv4 rows on the caller's IPv4 subnets and DHCPv6 rows on `accessible_subnet6_map()`, and matches no DHCPv6 row while IPv6 is off (RBAC-010). The alert follows RBAC-006: it is sent with the paired IPv4 subnet's id, and `client_problems` being a scoped alert type, an unpaired IPv6 subnet's alert fails closed for a channel with a scope. The kea-dhcp6 pass keeps its own watermark, uses the clock offset measured for the host from kea-dhcp4 and writes nothing to the per-server read status behind Health's sweep row, which stays a statement about the kea-dhcp4 log.

**The alert is decided per (kind, client, subnet), and a decision survives the log rotating (v5.68.0-beta.13, Q148).** The count that
crosses `client_problem_threshold` was kept per (kind, client) across every subnet, then reported to a channel scoped to one of them:
two NAKs in a subnet a channel cannot see plus one in its own read as the three that fire, and the message said so, while the Problems page
would have shown that channel's users one. `client_problems.collect` now keys `recent` by (kind, client, subnet) with `None` a key of its
own ("no attributable subnet", for unrestricted channels only, as before), the delivery is recorded on that subnet's rows alone, and the page
keeps grouping by client for display. The retry used to re-read the same 1000-line tail to re-check the threshold, so on a busy server the
lines that qualified the alert rotated out inside the 30-minute retry bound and an alert the sweep had decided to send was never sent
though its row said it failed. Migration 32 adds `qualified_at` and `qualified_count`: the sweep writes them on a key's rows when it first
crosses the threshold, the retry reads THEM rather than the tail until the alert is delivered, the row is resolved, or the qualification is
24 hours old (then cleared; a recurrence earns a fresh one), and the message carries the persisted count and the time it qualified.
A delivered alert clears the qualification on that subnet's rows (v5.68.0-beta.14): nothing is left to retry. **A row's subnet is part of
its identity (v5.68.0-beta.14, Q149).** Migration 33 added `scope_key` (`COALESCE(subnet_id, -1)`) to the unique key, so the same client's events
in subnet B, B and A are two rows - each with its own count, first/last time, alert state and resolution - and the newest event no longer moves a
row between subnets. The migration deletes the existing rows (they may be cross-contaminated) and resets each server's log watermark: the inbox
starts again and the next sweep refills it from the log tail, the first read of a server recording without alerting as always.

### 6.1 On-disk layout (v5.13.0, extended in v5.14.0, relocatable since v5.67.0)

Through v5.12.x the application tree under `/opt/jen` held user-writable
content — custom icons, the uploaded favicon and nav logo, database
backups, registry-installed plugins, the secret-key/MFA-key fallbacks —
so `www-data` needed write access to parts of the tree it also executes.
That is a persistence foothold: anything that can write a `.py` file Jen
imports, and later run it as `www-data` on the next restart, has a way to
stay resident across an update. v5.13.0 split the two apart; v5.14.0
added the versioned release directories.

The table below uses the historical defaults — `/opt/jen` (`app_dir`),
`/etc/jen` (`config_dir`), `/var/lib/jen` (`data_dir`) — what every
install gets when `/etc/jen-layout.conf` is absent, which is every
install before v5.67.0 and any install since that never asked to
relocate. §3.1 above covers where that file lives and why, and (since
v5.67.0-beta.5, Q117) the single `jen-update-root.py --check-layout`
implementation that now enforces every rule for both `install.sh` and
`uninstall.sh`: the three directories may not be nested inside one
another; none may live under `/tmp`/`/run`/`/proc`/`/sys`/`/dev`/
`/home` or be (or live under) a shared FHS root like `/etc`/`/opt`/
`/usr`/`/var`; each must satisfy a conservative path grammar; every
existing ancestor must be root-owned and not group/other-writable, a
hard refusal re-checked on *every* privileged run, not just at first
install; and each must carry (or earn, by content, on upgrade) a
`.jen-directory` marker before an install/upgrade/uninstall trusts it.
`docs/installation.md` Method 1c is where an operator actually sets
these at install time.

| Path | Holds | Owner / mode | What an upgrade does |
|------|-------|--------------|----------------------|
| `/etc/jen-layout.conf` (v5.67.0) | `app_dir`/`config_dir`/`data_dir`, if this install relocated any of them | `root:root`, `0644` | Written once, at fresh install. Never touched by an upgrade; hand-editing it to relocate an *existing* install is refused — `docs/runbooks.md` §5 is the real procedure. |
| `<app_dir>/.jen-directory`, `<config_dir>/.jen-directory`, `<data_dir>/.jen-directory` (v5.67.0-beta.5) | That directory's `role` and the Jen `version` that stamped it | `root:root`, `0644` | Written once `install.sh` has actually created the three directories (`--write-layout-markers`). A pre-Q117 install earns its markers retroactively, the first time `--check-layout --for upgrade`/`--for uninstall` recognizes each directory by its own real content. |
| `<app_dir>/releases/<X.Y.Z>/app/` | One release's full tree: `jen/`, `templates/`, `static/`, `plugins/` (every bundled plugin directory, seven today; `shipped_plugin_ids()`), `run.py`, the shipped external files (including `jen.service.template`), `docs/` | `root:root`, `a+rX` — read-and-execute only for `www-data` | Built whole under a `.staging-<ts>` sibling, then `os.rename()`d into place. Byte-compiled as root. The previous release's directory is left untouched. |
| `<app_dir>/releases/<X.Y.Z>/venv/` | That release's virtualenv, built for its own `requirements.txt` | `root:root` | Built fresh per release — the rollback is a true point-in-time revert of dependencies too. |
| `<app_dir>/current` | Relative symlink → `releases/<live>` | symlink | Flipped with `os.replace()` (atomic). A rollback flips it back. |
| `<app_dir>/` (flat, pre-5.14) | `jen/`, `run.py`, `templates/`, `static/`, `plugins/`, `venv/` | `root:root`, `a+rX` | Removed by the migration run / `install.sh` once the versioned layout is live. Docker stays flat. |
| `<app_dir>/plugins-installed/` (v5.27.0, §3.10) | Registry-installed plugins landed by `jen-plugin-install.service` | `root:root`, `a+rX,go-w` — read-and-execute only for `www-data` | Written only by `jen-update-root.py --plugins`, one plugin id at a time, via a staged-directory `os.rename()`. Untouched by a Jen release upgrade. |
| `<config_dir>/` | `jen.config`, its backups, TLS certs (`ssl/`), SSH keys (`ssh/`) | `www-data` | Never touched, except that `install.sh --configure` rewrites `jen.config` through `tools/private_write.py` (refuses a symlink, 0600 from the first byte). Root never reads a code snapshot or anything else back out of it (§3.1). |
| `<app_dir>/.rollback/` (v5.68.0-beta.16) | Root's own rollback material: `run.py.<ts>`, `jen.<ts>/` (flat-layout upgrade snapshots) and `ext.<ts>/` (the units, sudoers, `jen-update-root.py`) | `root:root`, `700` | Replaced on every upgrade; the rollback restores from it only after `_trusted_snapshot` (root-owned, no symlink, under this directory). |
| `<data_dir>/` | User content: `icons/`, `branding/` (`nav_logo.*`, `favicon.ico`), `backups/` (database backups), `plugins/` (legacy registry-installed, pre-5.27.0 — see §3.10), `plugins-enabled/` (enable markers), `plugin-requests/` (v5.27.0 install/remove markers + results), `keys/` (`.secret_key`, `.mfa_key` fallbacks) | `www-data`, `750` | Never touched. Populated once, on the upgrade to 5.13.0, by moving the old locations out of `<app_dir>`. |
| `/tmp` | Scratch only (`PrivateTmp=yes`) | per-service namespace | n/a |

`jen.service` is **rendered**, not shipped ready-to-use (v5.67.0):
`jen.service.template` carries `@@APP_DIR@@`/`@@CONFIG_DIR@@`/
`@@DATA_DIR@@` placeholders, filled in by `install.sh`'s
`render_jen_service()` at install time and by `jen-update-root.py`'s copy
of the same function on every later in-app update (`install_external_files()`
there renders instead of copying verbatim specifically so a relocated
install's unit is never silently overwritten with one hardcoded back to
the defaults). The rendered unit sets `Environment=JEN_ROOT=<app_dir>/current/app
JEN_CONFIG_DIR=<config_dir> JEN_CONTENT_DIR=<data_dir>` and
`ReadWritePaths=<config_dir> <data_dir>`; `systemd-analyze verify` checks
the rendered result both in `install.sh` (`verify_install()`) and in CI.

`extensions.JEN_ROOT` reads `<app_dir>/current/app` when it exists, else
the flat `<app_dir>` (the `JEN_ROOT` env var overrides both, for dev and
CI, and is how the rendered unit's `Environment=` line reaches the app
without any layout-specific code in `jen/extensions.py` itself).
Because `current` is a symlink flipped atomically, a running worker
that opened a file under it keeps reading the old release until it
restarts — which the updater does anyway.

`extensions.CONFIG_DIR` (v5.67.0) and `extensions.CONTENT_DIR` are the
single read surfaces for the `<config_dir>` and `<data_dir>` rows,
mirroring each other exactly: `JEN_CONFIG_DIR`/`JEN_CONTENT_DIR` env
override wins; else, in a source checkout (`JEN_ROOT` set),
`$JEN_ROOT/etc`/`$JEN_ROOT/var`; else the historical `/etc/jen`/
`/var/lib/jen`. `CONFIG_FILE`, `MFA_KEY_PATH`, `SSL_CERT`/`SSL_KEY`/
`SSL_CA`/`SSL_COMBINED`, `SSH_KEY_PATH` and `SSH_KNOWN_HOSTS` all derive
from `CONFIG_DIR`; `PLUGIN_DIR_ROOT` derives from the install root (the
same `<app_dir>` `JEN_ROOT` resolves against, with the versioned
layout's `/current/app` suffix stripped back off) rather than
`CONTENT_DIR`, since root-owned plugin installs live under the app tree,
not the data tree — see §3.10. The app factory best-effort *copies*
any content still in an old `/opt/jen` location into `CONTENT_DIR` on
every boot (idempotent, never clobbers, never crashes the factory) — a
safety net for a box the root-side move missed, and for the Docker named
volume that used to mount at `/opt/jen/static/icons/custom`. Serving is a
dedicated blueprint (`/content/icons/<name>.svg`,
`/content/branding/<file>`); the old `/static/icons/custom/…` and
`/static/nav_logo.*` URLs are gone.

Bundled, root-owned, and legacy-writable copies of a plugin can all
exist for the same id at once (a box that installed `ipam` from the
registry, then upgraded, then reinstalled it under v5.27.0's split —
see §3.10). `discover_plugins()` scans bundled, then
`/opt/jen/plugins-installed` (root-owned), then `/var/lib/jen/plugins`
(legacy writable) — the highest manifest version wins (`jen.version.parse_version`),
and on a tie the copy scanned later, so a legacy writable copy still shadows a
root-owned one of the same version until the root install's own final step removes
it. A copy installed from the Plugins page that is older than the bundled one does
not run in its place (7.4.0-beta.5: an older DNS Sync read IPAM Lite's IPv6 rows as
IPv4 ones); the Plugins page says so. `_plugin_dir()` follows the same rule. Uninstalling a
bundled-only plugin disables it rather than deleting release-owned
files.

### 6.3 Concurrency, pool sizing and retention (v5.68.0-beta.17, Q152)

Jen runs one gunicorn worker with N threads (`[server] threads`, default 8) and one scheduler in the same process. Three things that were each
right for one request at a time were not right for N, and one family of tables had no lifecycle at all.

**The config file has one writer at a time.** Every `AppConfig` writer (`write_value`, `write_values`, `write_subnets`, `write_subnets6`,
`mutate`) is read-modify-write: read `jen.config`, change one thing, replace the file. Two Settings saves at once - two admins, or a save racing
the setup wizard or Author Kea Config's `[subnets]` write - were a lost update: the second read missed the first write. A single class-level
`RLock` (`AppConfig._write_lock`) is held from the read to the end of the reload, so what a writer reads is what is on disk when it replaces it and
the `extensions.*` globals are re-derived in the order the file changed. It is an RLock because `mutate`'s callback may call a writer, and
class-level so every instance serializes against every other. Readers take no lock: `os.replace` means they see the old file or the new one.
It guards threads in this process only - the installer is another process, see the next paragraph.

**...and the installer takes the same lock (v5.68.0-beta.18, Q153).** `install.sh --configure` runs an interactive wizard and rewrites `jen.config` with Jen
running, so a Settings save made during the wizard was overwritten by the installer's older copy (and everything the wizard never asks about - `[oidc]`,
extra Kea servers, `[kea6]`, `[subnets6]`, the update channel - was dropped with it). Every writer now also takes an exclusive advisory `flock` on
`<config>.lock` for its whole read-modify-replace (once per thread: the RLock allows a nested writer and a second descriptor in the same thread would queue
behind the first), waiting up to 30 s and then raising `ConfigFileLocked` (a Settings save says why instead of writing); the lock file is created 0600 owned
by the service user and never opened through a symlink. **It fails closed (v5.68.0-beta.19, Q154):** beta.18 degraded to the in-process lock alone, with a
log line, when the lock file could not be opened - exactly when something is wrong with it, the lock was silently gone. A symlink is now refused, and a file this
account cannot open (a root-owned 0600 one from an older run, a mode of 000) refuses the save (`ConfigFileLocked`) with the path, the reason and the `chown`/`chmod`
that fixes it. (beta.19 first "repaired" such a file by renaming a new one over it; v5.68.0-beta.20, Q155, removed that - a lock is an inode, see §2: the file is
normalized in place by the installer on every upgrade and `--configure`, never replaced.)
`install.sh` requires `flock` (the preflight checks it, the dependency step installs `util-linux` when it is missing, and `--configure` refuses without it).
`install.sh --configure` takes the lock before it reads anything (`_config_lock_acquire`) and holds it through `write_config`; because the wizard is
interactive, `write_config` then re-reads the live file and merges the answers INTO it (`tools/config_merge.py`): a key the wizard did not ask about keeps its
live value, a key the operator changed in the wizard wins, and a key the operator left as it was never undoes a newer save. Every other write the installer makes
of the config or its backup goes through `tools/private_write.py --lock`. **`--configure` seeds the wizard from the live file (v5.68.0-beta.21, Q156).** The wizard reads
the Kea connection, the Kea database, the SSH target and the DDNS settings (fifteen answers) with `_cfgval` - an answers file, else the `JEN_*` environment, else EMPTY - and
never prompts for them (Jen's own /setup connects Kea), so an interactive `--configure` wrote them blank; the merge faithfully applied the blanks (a blank differs from the
snapshot), and a configured box restarted into /setup without its Kea connection or its DDNS token while upgrading.md promised the opposite. The merge test built the
wizard's file FROM THE SNAPSHOT, a wizard install.sh does not have. `_run_configure_mode` now calls `_seed_answers_from_live` (through `tools/config_merge.py --answers`)
before the wizard: every one of the fifteen the live file holds goes into `ANSWERS` unless an answers file or an environment variable already has it, which also makes the
merge's "the operator accepted the default, live wins" rule reachable. A CI install leg installs a box with a Kea connection, an SSH target and a DDNS token, runs
`--configure` with an answers file that says nothing about Kea, and greps them all still there. v5.68.0-beta.22 (Q157) extends the seed to the five PROMPTED answers (`WIZARD_DEFAULTS`: the two ports and the Jen database's host, user, name): `--answers` prints them as `DEFAULT_<name>`, `LIVE_DEFAULTS` holds them and `_ask` offers that as its default, so Enter or an unattended run keeps what is configured; the seed reads the tool's output into a variable (a failing exit is a `fatal` naming the file and the code, not an invisible process-substitution status) and a multi-line value travels on one line (newlines as backslash-n, backslashes doubled) and is unescaped with `printf %b`. `AppConfig.mutate` hands its callback the parser to change and writes THAT parser
when it returns, so a writer called from inside the callback would write to disk and then be silently overwritten; it now raises
`RuntimeError("mutate the parser you were given")` (the old test codified "the outer write then wins").

**The provider pool is sized for the server, not for one page.** Investigation and search providers (one per bundled plugin) run on a shared
pool so the one-second budget is a bound (`jen/services/provider_budget.py`). It had 4 workers and a ceiling of 8 outstanding calls, with
seven providers per page: a second admin's page opened while the first's seven calls were in flight got one slot and six "unavailable (busy)"
cards. The workers now follow `[server] threads` and the ceiling is `max(16, 2 x threads x registered providers)`, set once by `configure()`
after the plugins have registered (a plugin install needs a restart, so the count is fixed for the process). A call over the ceiling waits for a
slot until ITS PAGE's deadline and is shown "busy" only if the deadline passes while it waits; abandoned calls still keep their slot until they
really end, so hung providers cannot pile up past the ceiling.

**One read of the Kea log per server, shared.** The live watch on Trace re-tailed every 3 s per watcher; two admins on one server doubled the
load on the Kea host. `jen/services/log_tail.py` keeps one read per (server id, path) for `WATCH_STEP_S` (3 s) and makes a reader that
arrives mid-read wait for it; Trace and Explain's log read (the layer below its own 30 s per-MAC cache) both use it, the Problems sweep does not
(it needs a current read, every five minutes). A failed read is kept for the window too.

**An alert's state knows whether anyone was told (v5.68.0-beta.19, Q154).** `alert_state:<type>:<key>` is a JSON object: `a` active, `n` notified, `t` last
attempt, `c` attempts since it last changed, `d` when it was notified. beta.18 set the state after the send whatever the send returned, so every channel down - or
no channel eligible yet - suppressed the warning until the condition recovered, and a later `_ok` went out for a warning nobody had received. `notify_condition`
is the one helper (utilization high/ok, pool exhaustion/ok, packet health/ok, cert_expiring per 30/7/1-day bucket, pool_forecast): `n` becomes true only when at
least one ELIGIBLE channel returned ok (`send_alert` answers `[(channel, ok, error)]`, empty when none was eligible); until then it retries with backoff (1, 2, 4
... 60 minutes) for as long as the condition holds, including after a channel is enabled later; one successful channel counts as told (the others are not
retried); the `_ok` is sent only when `n` was true; `repeat_after` is the forecast's weekly reminder. A value written by beta.18 (`"1"`/`"0"`) read as
active-and-notified / inactive.

**Recoveries are state too, and nothing is gated on the calendar day (v5.68.0-beta.20, Q155).** `notify_condition` ignored the `_ok`'s result and cleared the state, so a
recovery that failed was never retried and the operator kept "high" forever. The object gains `r` (recovery pending): when the `_ok` is not delivered the condition goes
inactive with `r` set and every pass retries the `_ok` with the same backoff until a channel takes it (none eligible counts as not delivered, so enabling the channel
later delivers it); the WARNING is never re-sent while a recovery waits, and if the condition returns first the earlier warning stands (`r` clears, nothing is sent).
beta.18's `"1"` now reads as active and NOT notified - beta.18 wrote it without checking the send, so "delivered" was a guess that hid an undelivered warning until
recovery - which costs one attempt on the next pass after the upgrade (a possible single duplicate beats a missed warning). The state is written only when it changed (the
quiet path used to upsert one settings row per type and subnet on every 30-second pass). The certificate and forecast conditions were evaluated once per process-day,
so the backoff above could not run: a one-day certificate warning whose channel was down was next tried tomorrow, after the certificate expired. The alert loop now
evaluates them every `CONDITION_INTERVAL_MINUTES` (15) - free for a delivered condition, since nothing is read from a channel and nothing written - with the two
expensive inputs, the certificate file's days-left and the forecast fit, cached for `CONDITION_CACHE_MINUTES` (60). `tests/test_alert_delivery.py` runs the real
`check_alerts` loop on an injected clock (`time.sleep` advances `alerts._utcnow`): a cert warning whose first send fails is attempted again two minutes later, the
forecast likewise, and the file is read once an hour.

**Liveness (v5.68.0-beta.19, Q154).** Health's *Background workers* row asks `background.liveness()`: the scheduler object exists and `.running`, every core job
is registered (`scheduler.CORE_JOB_IDS`), the alert-loop thread and the plugin periodic thread `is_alive()`; `start_scheduler` records why it did not start. The
*Problems inbox sweep* row is a skip for `MISS_LIMIT x SWEEP_INTERVAL_S` after the workers started and a failure after that when the sweep has never run. v5.68.0-beta.20
(Q155): `liveness()` also reports the **event dispatcher** (`events.dispatcher_running()`, with `events.queue_depth()`) - with it dead `emit()` does not fail, it runs every
subscriber inline on the thread that emitted, and the row used to stay green. beta.20 made the dispatcher down with the other three alive a `warn`; **v5.68.0-beta.21 (Q156) made a dead
dispatcher thread a `fail`** - one contract, stated once here and in the Health table: the row FAILS when any worker is not alive (the dispatcher included, and it is named when it is down too)
and WARNS when the dispatcher is alive but not keeping up (below).

**What each `lease_history` column means (v5.68.0-beta.19, Q154).** `active_leases` - the subnet's whole count of active, unexpired leases
("active clients"; a reservation outside every pool is one). `pool_used` - the active leases INSIDE the subnet's pools at snapshot time
(`pools.consumption`); the number every derived capacity figure divides by `pool_size` (Health's pool row, the forecast and the pool-forecast
alert, Prometheus' `jen_subnet_utilization_ratio`, Reports' free/utilization/high-water/projection, the dashboard's history percentage). It is
NULL for every row written before migration 34 and for a snapshot taken while Kea's config was unreadable, and a NULL row is ignored (never read as
0, never back-filled - what was in the pools then cannot be reconstructed): the forecast says "insufficient history" until enough new snapshots
exist. `pool_size` - the total of every pool (`pools.total_pool_size`). `reserved_leases` - how many reservations are CONFIGURED in the subnet (charted as
"Reservations configured"; it is not how many hold a lease). `dynamic_leases` - active leases whose hwaddr matches no hwaddr-type reservation (a
client-id reservation counts as dynamic, so it is not a capacity series; the column stays for exports).

**Retention, in one place.** Every history table Jen writes, with what prunes it:

| Table | Pruned by | Setting (default) |
|---|---|---|
| `lease_history` | `alerts.purge_history()` | `history_retention_days` (90) |
| `lease6_history` | `purge_history()` - IPv6 on or off | `history_retention_days` (90) |
| `server_stats` | `purge_history()` | `history_retention_days` (90) |
| `events` | `purge_history()` | `events_retention_days` (90) |
| `alert_log` | `purge_history()` (`_purge_old_alert_log`) | `alert_log_retention_days` (180) |
| `audit_log` | `purge_history()` by `created_at` | `audit_retention_days` (90; 0 = keep forever) |
| `client_problems` | the daily cleanup (`client_problems.prune`) | 30 days, fixed |

`purge_history()` (v5.68.0-beta.19, Q154) touches `jen_db` ALONE - each table in its own try, one failure never stops the rest - and is called by the snapshot
job in a `finally` after the Kea snapshots (so a Kea outage cannot stop Jen's own retention, which used to run inside `take_lease_snapshot` after the Kea
database was opened) and by the daily 00:05 cleanup. The audit-log cleanup it replaced (and the immediate one on the Settings page) deleted by a `timestamp`
column the table does not have (`created_at`), so it had never removed a row.

`alert_log` is also the source of the Prometheus counter `jen_alerts_sent_total`, and a counter that drops is read as a reset: what the job
removes is first counted into `settings.alert_log_pruned_totals` (JSON keyed `type|status`) in the same transaction, and the metric is the
live rows plus that total, so the exported number never goes down. **The purge serializes before it counts (v5.68.0-beta.20, Q155).** beta.17 counted the
expiring rows and only then took `FOR UPDATE` on the totals row, and the purge runs from the alert thread every `snapshot_interval_minutes` AND from the daily 00:05
cleanup: two overlapping passes both counted the same rows, so a counter that by design never decreases was permanently high, and a `FOR UPDATE` on a row that does not
exist yet (the first purge) serialized nothing. `_purge_old_alert_log` now `INSERT IGNORE`s the totals row (its own committed statement - the shared lock a duplicate
`INSERT IGNORE` takes is gone before the exclusive one is asked for, or two passes would deadlock), takes it `FOR UPDATE`, and only then counts, deletes and adds; a
second pass waits at the lock and finds the rows gone. The DELETE's rowcount must equal what was counted, else everything rolls back and the pass is logged as failed;
stored totals that are not a JSON object are never overwritten (the rows stay, the pass fails). A failed pass returns `None` and `purge_history` reports `None` for
`alert_log` like every other table - it recorded `0` ("nothing to remove") before. `tests/test_alert_log_retention.py` holds the totals row from a test connection and
asserts a purge WAITS before counting, and runs two real purges at once (six rounds, with and without the totals row) asserting every row is counted exactly once.
`lease6_history` had existed since v5.0 and nothing wrote it; with IPv6 on
the snapshot pass now writes one row per IPv6 subnet (active leases by type, reservations by type - no pool size, a /64 has none to measure),
and with IPv6 off nothing in this path runs (`TestZeroBehaviorChange`).

**The log reader decides before it asks (v5.68.0-beta.21, Q156).** `explain_context.read_log` computed the order of the servers - one HA `status-get` each, a 10 s timeout for a
Control Agent that is down - before it looked at `allowed`, its cache or `fetch=False`, so the Overview's "never a fresh round trip" read paid for it on every `/client` render and
again for each of Explain, Config and Changes (`LOG_TTL_S` bounded the log read, not the probe). The order is now `allowed`, the configuration-only states, the per-MAC cache,
`fetch`, and only then `_evidence_servers()`, which is memoised for `LOG_TTL_S` (keyed by the configured server ids): at most one `status-get` per server per 30 seconds across
every caller. `TestTheHaQuestionIsAskedRarely` counts the probes: zero for an Overview render and for a cached read, one per server for a whole page's worth of readers, one more
after the window.

**Background work that has to keep its promises (v5.68.0-beta.21, Q156).** A sweep of every thread, loop, job and pool with seven questions (what if the body raises, the
database is down at start, a connection or lock is held across I/O, something grows without bound, a worker hangs, a second worker runs it, SIGTERM arrives) found six
contracts that did not hold. *The daily summary:* it was due when `now.hour == h and now.minute == m`, checked once per outer cycle, and a cycle is 6 x (probe + 5 s) - 90 s
with one server down, plus the heavy block - so the one-minute window was missed with no log line. It is due AT OR AFTER its time, once per day, with `daily_summary_sent` (the
date) persisted so a restart after the summary does not send it twice; a start after the configured time with NO record counts as sent today (it must not announce a "daily"
summary at an arbitrary hour because the process started then), and a summary that failed to build is retried no more often than every 15 minutes and is not recorded as sent.
*The settings cache:* a failed reload left its timestamp alone, so the next call reloaded again - and with the Jen database down each attempt costs a pool creation (10 s connect
timeout) and a direct connect (10 s): `check_session_timeout` on every request and about four reads per subnet per alert-loop pass made a pass take minutes and the 5 s kea_down
cadence was lost. The cache now keeps serving the last values it read (`default` only when it never read any) and retries after `_SETTINGS_RETRY_S` (5 s); `db.get_jen_db` /
`get_kea_db` record a failed pool creation and within `_POOL_RETRY_S` (10 s) only try the direct connect, once per call, outside the pool lock. *Plugin periodic jobs:* a job that
was `running` was skipped for ever and `_run_one_periodic` has no deadline, and `Thread.start()` ran outside the lock with no rollback; the start is guarded (a failure is a failed
run, `running` back to False), each run records `last_finished` and the outcome of the last three, `liveness()` carries `periodic_jobs()`, and the Background workers row FAILS for
a job `running` more than twice its interval (naming plugin and job) and warns when its last three runs failed. *The event dispatcher:* a dispatcher stuck inside a subscriber is ALIVE, so beta.21
reported {running, queue_depth, last_dispatch_age_s, dropped} and warned when events were queued and none had FINISHED for a minute. v5.68.0-beta.22 (Q157) judges it by what is waiting NOW:
each queued event carries its enqueue time, the loop stamps when it STARTED the event it is on, and `dispatcher_status()` = {running, queue_depth, current_age_s, oldest_queued_age_s,
last_dispatch_age_s, dropped_recent (the last 10 minutes), dropped_total}; the row WARNS when `current_age_s` or `oldest_queued_age_s` exceeds 60 s or there were drops in the last 10
minutes (the lifetime total is only text - one old overflow no longer warns for the life of the process, and an idle hour followed by a burst no longer reads as stuck), and FAILS when the
thread is dead. *Orphaned state:* `_clear_orphan_states` deletes `alert_state:<type>:<key>` rows
whose subnet or server is no longer configured (no `_ok`; since beta.22 an empty live set clears too - see "Every claim is backed..."), and the Problems sweep deletes the per-server settings keys of a removed server.
*The device seed:* the `known_macs` seed ran once before the alert loop, so a Jen database that was down at start left it empty for the life of the process and every known
device that was offline at start fired `new_device` when it came back; it is retried at the top of each cycle until it works and `new_device` waits for it.

**Every claim is backed by the result of the call that made it (v5.68.0-beta.22, Q157).** beta.21 fixed several contracts at the FIRST call and left the second with the old shape. *The daily
summary* returned True after `send_alert(...)` whatever the channels answered and the loop recorded the day as sent; it now returns "delivered" (an ELIGIBLE channel took it), "undelivered" (it
was built and nobody did) or "failed" (it could not be built), keeps the built text in `_pending_summary` so a retry does not rebuild, records `daily_summary_sent` ONLY on delivery,
retries "undelivered" with the notification backoff (1, 2, 4 ... 60 min) and "failed" every 15 minutes, and logs a record that could not be written (`set_global_setting` returns a bool; a
restart may then send one duplicate - the documented trade-off against sending none). A start with the Jen database down no longer reads `daily_summary_sent` through an empty cache:
`_summary_sent_date()` returns `UNKNOWN` until the settings table has been read (`user.settings_ever_loaded()`), and the loop sends nothing until it knows. *The settings cache reload is
single-flight*: one thread reloads (a non-blocking lock; a first-ever load waits for the holder once), everyone else returns the stale cache, and the holder alone moves
the cooldown (`_settings_next_try`, renamed `_settings_next_try_mono` in beta.23) - fifty threads during an outage are one connect attempt. **v5.68.0-beta.23 (Q158):** the cooldown was set from the reading taken BEFORE the connect (`now + 5`), so a failing connect that took
12 s (a 10 s timeout plus a pool creation) put the deadline 7 s in the past - the very next call connected again, and the threads that had waited behind the holder on a cold start (a blocking acquire
while nothing was ever loaded) re-checked against that past deadline and each connected too. It is now `_settings_next_try_mono`, taken from `time.monotonic()` AFTER the failed attempt ends (the cache
TTL stays on wall time), and a waiter that takes the lock re-reads both clocks and, inside the cooldown, returns what it has (`default` on a cold start): one connect per cooldown, whatever the failure cost. *The kea6 pool* has the same throttle as the jen and kea pools (the direct connect outside the lock).
*A failed periodic-job start* is retried after `min(interval, 60 s x 2^(failures-1))` - it advanced `next_due` by a whole interval before the spawn and the failure branch did not put it
back. *Orphan cleanup* no longer skips an empty set: `SUBNET_MAP` / `KEA_SERVERS` are the last APPLIED config, so empty means the last subnet or server was removed; the gate is whether a config
has been applied at all (`extensions.cfg`). *The config lock* turns every flock failure into `ConfigFileLocked` with the errno, and names the DIRECTORY (not a lock file to chown) when the
file could not be created.

**`read_log` chooses the newest complete exchange across servers (v5.68.0-beta.22, Q157).** It broke at the first server in order (HA-active first) whose exchange was complete and never compared
times across servers, so after a failover the old active's older exchange beat the standby's newer one. It now collects the complete exchange of every reachable server and takes the newest by
its last line corrected by `_clock_offset_s` - ordered only when BOTH offsets are known; within `CLOCK_TIE_S` (5 s) or with an offset unknown, the first in `_evidence_servers` order wins, and the
view carries `also_seen_on` (names), shown on the Explain tab as "another server also logged this client at about the same time". **v5.68.0-beta.23 (Q158):** that field was filled only when
BOTH offsets were known and the times were within 5 s, so with an offset unknown the second complete exchange was silently not mentioned although the docstring said it was. It is now
`other_complete: [{"server", "comparable"}]` - one entry per other server that logged a complete exchange: `comparable` True when both log-clock offsets are known and the exchanges are within
`CLOCK_TIE_S` ("another server also logged this client at about the same time (X)"), False when a clock could not be compared ("another server also logged a complete exchange (Y), but the two
clocks cannot be compared, so this one was chosen because it is first in order"); two comparable exchanges more than 5 s apart name nothing - the newer won and the other is simply older.
Incomplete exchanges stay the fallback only when no server has
a complete one, and fields are never mixed across transactions. The IP map follows the same rule as every subnet surface: a user who may see no subnet at all gets "no subnet you can see" and
nothing is queried (it used to fall back to the first configured subnet; found by the grep for the old spelling), and the authorization matrix has the cell.

**The servers' logs are read at once, inside one budget (v5.68.0-beta.23, Q158).** `read_log` tailed every server in turn, each with its own 15 s timeout (`TAIL_TIMEOUT_S`): one good server and three unreachable ones was ~45 s on top of the HA probes. It now submits every SSH server's tail to a module-level `ThreadPoolExecutor(max_workers=EVIDENCE_WORKERS=4)` (created on first use, not at import) and reads the answers in server order against ONE deadline, `EVIDENCE_BUDGET_S = 20`. The newest complete exchange among the answers that arrived in time is chosen exactly as before (fields never mixed); a server that did not answer in time is listed in `view["not_checked"]` and the Explain tab says "N server(s) could not be checked in time (names)" - never silently dropped - and when none answered the view is the error state with that count in its message. A read that has not started is canceled; one that has runs out its own timeout - the SSH connect has its own 10 s before the 15 s `TAIL_TIMEOUT_S` starts, so about 25 s - and its result is discarded (a late answer never changes the cached view). A view built from a failure or from servers that did not answer in time is kept for `log_tail.TTL_S` (3 s), not `LOG_TTL_S` (30 s), so a late answer is used on the next look (fixup 4, F7a). The pool is sized `max(EVIDENCE_WORKERS, 2 x SSH servers)` at first use (F7b), and `kea_host.tail_log` turns an SSH timeout or a reset socket into a failed read (F7c) - it used to escape as an exception, so `log_tail`, which keeps a failed read for its window, kept nothing and every page re-ran the whole hang. A hung read still occupies a worker until its own timeout, so concurrent reads can queue behind it - those time out inside the budget too and are named. Bounded waits, not termination: the same statement as for the provider pool above. Measured by `tests/test_kea_log_transactions.py::TestTheLogsAreReadConcurrentlyInsideOneBudget` on a 1.0 s budget: one fast + three silent servers 1.02 s, two fast 0.00 s, one fast + one slow (0.4 s) 0.41 s, all silent 1.00 s, the budget expiring on a 2.5 s read 1.02 s - never the sum of the per-server timeouts.

**The Problems inbox caps what a log can add (v5.68.0-beta.21, Q156).** A group is keyed by (kind, client, address, subnet), so a thousand-line tail of declines from
spoofed MACs and requested addresses added up to a thousand rows per sweep, kept 30 days; `MAX_DB_ROWS` bounds only the two lease-database kinds. At most
`MAX_NEW_KEYS_PER_SWEEP` (200) NEW keys are recorded per server per sweep (`_cap_new_keys`: a key that already has a row always updates; of the new ones the newest
`last_ts` are kept); the rest are counted in `summary["dropped_keys"]`, logged once per sweep and stored (`client_problems_dropped`) for the Problems sweep Health row,
which warns "N problem keys dropped last sweep - a NAK storm?" until a sweep drops nothing.

**The Problems sweep records whether it can read.** Per SSH-configured server it keeps the last successful read, the last error and the
count of misses in a row (settings keys `client_problems_read:`, `_err:`, `_miss:<id>`) and its own last run (`client_problems_swept`); the Health
Center row `problems_sweep` fails after `MISS_LIMIT` (6) misses - thirty minutes - or when the sweep itself has not run for that long, and reads
only these records, never SSH.

### 6.2 Recovery bundle (v5.44.0)

`jen/services/recovery.py` builds a single encrypted archive
(`jen-recovery-<host>-<ts>.tar.enc`) that a new install can restore from
via `sudo ./install.sh --restore <bundle>` — see the admin guide's
"Recover Jen on a new machine" runbook for the operator-facing flow. The
payload is deliberately simple: a plain uncompressed tar of the members
below, encrypted with a key derived from an operator-supplied passphrase
via Scrypt (N=2^15, r=8, p=1) — no key material is stored anywhere;
losing the passphrase loses the bundle. A corrupted or edited bundle
fails the same way a wrong passphrase does — the readers deliberately
never distinguish the two, to avoid leaking which guess was closer.

*Two envelope formats, both readable (v5.65.0).* `JENREC1` — `MAGIC ||
salt || nonce || AES-GCM(whole tar)`, `MAGIC` as the associated data —
is one AEAD message, so writer and reader each hold the bundle in memory
(peak about 3x its size, hence its 200 MB cap, which `encrypt()` still
enforces before key derivation). The export route now writes `JENREC2`,
a chunked AES-GCM stream, so a bundle is never in memory on either side:

```
header  = "JENREC2"(7) | version(1) | salt(16) | chunk_size(4, BE) | nonce_prefix(8)   (36 bytes)
chunk n = AES-GCM(key, nonce = nonce_prefix | n(4, BE),
                  plaintext = chunk_size bytes of the tar (the last chunk: the tail + an 8-byte
                              BE trailer holding the total tar length),
                  AAD = header | n(4, BE) | is_last(1))
```

The counter and `is_last` are authenticated, and so is the header (salt,
nonce prefix, chunk size) through the AAD, so a chunk cannot be dropped,
duplicated, reordered, truncated off the end, appended after, or moved
into another bundle without a tag failing. The reader never trusts a
length or a flag it has not authenticated: it decides "is this the last
chunk" from EOF and the AAD makes a wrong guess fail; it refuses a chunk
size outside 4 KiB–64 MiB before allocating anything; and on the first
failure of any kind it truncates what it had written and raises the same
`BadPassphrase` as a wrong passphrase. Chunks are 4 MB, so writer and
reader hold about two chunks: `build_stream()` writes tar entries
straight into the cipher (files are handed over as paths and read in
small pieces), `decrypt_stream()` writes plaintext to a scratch file
that `restore.py` extracts from and deletes. The cap is now 2 GB of tar,
checked against the file sizes before anything is written and again by
the running total. `restore.py` detects the format by magic
(`decrypt_any()`); its extract and rollback paths copy files in 1 MiB
reads rather than reading each whole. The database dump inside the bundle
was still assembled in memory by `dbexport` until v5.66.0-beta.4 (Q106):
`dbexport.write_jen_export()` now streams it, one row at a time from a
server-side cursor, straight to a 0600 temp file beside the bundle's own —
`audit_log` ("can be large") no longer means holding the whole table (and
a second, `json.dumps`'d copy of it) in memory just to build the export.
The RESTORE side is the one that still holds the whole document at once
(`gzip.decompress` + `json.loads` of the entire export) — a streaming
IMPORTER would need a line-delimited format, a bigger change left out of
this Q on purpose — so the recovery manifest now records the export's
uncompressed size and row count, and `jen.tools.restore` checks that,
times a measured (not guessed — `tests/test_dbexport_streaming.py`)
memory factor, against `/proc/meminfo`'s `MemAvailable` BEFORE it stops
or touches anything, refusing rather than risking an OOM kill mid-import.

**The bundle is everything in §6.1's `/etc/jen/` row and most of
`/var/lib/jen/`, in the clear once decrypted — it is explicitly NOT
redacted.** That is the whole point (a partial bundle can't reconstruct
a working install), but it means the file is exactly as sensitive as
`/etc/jen` itself: `jen.config` (every DB, Kea Control Agent, and OIDC
credential Jen holds), the MFA encryption key (§3.6 — without it, every
stored TOTP secret and passkey the export/import cycle otherwise
survives becomes permanently unreadable), the Jen-managed Kea CA and
Jen's own HTTPS key if configured (§3.12), and the SSH keypair used for
every Kea host (§3.2). Alongside those: a full `write_jen_export()` of
every `jen_db` table AND every table any installed plugin owns (§3.16 —
`dbexport.export_tables()`, not just the fixed core set; optionally minus
`audit_log` — "without audit history" on the bundle form), and
`/var/lib/jen` content minus `backups/` (redundant
with the fresh export just taken) and the plugin-code trees under
`plugins-installed`/legacy `plugins/` (§3.10) — a restore re-registers
installed plugins by id/version and leaves fetching their code to the
existing registry-install path, the same trust boundary as §3.7, rather
than smuggling arbitrary plugin code through the bundle. The export
route requires superadmin plus step-up re-authentication
(`recent_auth_required`, same gate as other high-sensitivity actions)
and is audited (`RECOVERY_BUNDLE_EXPORT`); the page itself carries an
explicit non-redaction warning rather than relying on an operator to
infer it.

Restore (`jen/tools/restore.py`, invoked by `install.sh --restore`) runs
as a standalone script against an already-`install.sh`'d box — it never
sets up the venv, systemd unit, or sudoers grant, and it never touches a
Kea host directly (a bundled `kea-configs/*.json` is a reference copy
only). It refuses outright — before writing anything — if the bundle's
Jen MAJOR doesn't match the target install's, or if a Kea server named
in the bundle's own (not-yet-installed) `jen.config` is reachable right
now and running a different Kea MAJOR than the manifest recorded at
export time; an unreachable server only warns, since Kea may simply not
be up yet during a recovery. Restored `/etc/jen` files keep the mode
`§6.1` already specifies (`0600`) and take on whatever ownership already
exists at the destination, rather than the script guessing a service
username.

Restore is a lifecycle, not just a write (v5.49.0-beta.4): stop the service
if it is a running systemd unit, snapshot `/etc/jen`, the content directory and
the database to `<content>/backups/pre-restore-<ts>/`, apply, start, poll the
unauthenticated `/api/v1/health`, and roll the snapshot back on any exception
or a failed health-check (`--rollback <dir>` repeats it by hand; `--no-stop`
skips the service control). `systemctl` is run with list arguments from the
installer's own root context — the same "installer run via sudo" boundary as
every other `install.sh` mode, so it adds no sudoers line.

## 7. Known gaps (as of this writing)

Documenting these here rather than letting them go unstated:

- **The Health Center (`/health-center`, v5.12.0) is deliberately
  read-only and does no SSH at render time.** Every check runs against
  the Kea HTTP API, the two databases, local files, or state Jen already
  persisted — never a live SSH command to a Kea host. This is what makes
  it safe for a `viewer` to open and safe to poll. It surfaces problems
  and links to the page that fixes them; it does not fix anything itself.
- **No DNS/BIND9 management.** Jen is DHCP-only.
- **No professional external security audit.** See `SECURITY.md` for
  the honest framing of what level of scrutiny this project has
  actually had.
- **The deployed application tree can no longer accrete stale files
  (v5.14.0).** Each release is a fresh directory built from that
  tarball's contents and switched in with one symlink flip, so a file
  dropped from a later release is simply absent from that release's
  `app/`. The *source repository* can still quietly carry a file that no
  clean-checkout tarball ever had (discovered in the v4.4.14 cleanup:
  the retired `jen.py` monolith and some relocated `docs/` files had
  persisted in the real repo for releases). The mitigation for that is
  still to periodically diff the published GitHub archive
  (`github.com/<repo>/archive/refs/tags/vX.Y.Z.tar.gz`) against the
  working tree that built it.

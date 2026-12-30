# Security testing procedure

Driftband has an automated security test suite
(`backend/security_test.go`, harness in `backend/testenv_test.go`). It runs
against a real PostgreSQL and the real HTTP router, so it exercises exactly
what is deployed. **Every change must keep it green, and every new feature
must extend it.** It is the backend layer of the full suite described in
[TESTING.md](TESTING.md) (browser tests, OWASP ZAP, image and dependency
scanning), which maps every OWASP Top 10 risk to the tests that cover it.

## Running

Only Docker is needed:

```bash
scripts/security-tests.sh                      # whole suite
scripts/security-tests.sh -run TestTwoFactor   # one test
scripts/security-tests.sh -v                   # with request logs
```

The script starts a throwaway Postgres, runs `go test ./...` in a Go
container and removes everything afterwards. CI runs the same suite on
every push and pull request (`tests` job in `.github/workflows/ci.yml`).

Without `TEST_DATABASE_URL` the database tests are skipped, but
`TestEveryRouteIsCovered` still runs, so `go test ./...` alone catches an
uncovered route.

## What is covered

Generic checks, run for **every API route** listed in `securityMatrix`:

| Test | Guarantees |
|---|---|
| `TestEveryRouteIsCovered` | every route in `apiRoutes()` has a matrix entry; GET never changes state; every other route declares an audit action, unless its entry marks it as one that only reads (a credential sent in the body instead of the address) |
| `TestUnauthenticatedRequestsRejected` | no session, forged token and expired session all get 401 |
| `TestRoleEnforcement` | admin-only routes refuse members (403, audited as `denied.*`) and work for admins and owners; platform routes (`/api/admin/*`) refuse every tenant role and work only for superadmins; member routes work for members |
| `TestTenantIsolation` | another organization addressing your objects gets 404 and changes nothing; list endpoints never show foreign data |
| `TestEveryChangeIsAudited` | each successful change writes its audit action with user and client IP |

Specific checks:

- **Passwords**: Argon2id with unique salts, no plaintext; registration
  validation; change needs the current password and a matching
  confirmation, signs out other sessions; password confirmations are rate
  limited.
- **Registration**: name, email and password lengths are bounded, an email
  holds no spaces or control characters; new organizations from one client
  address have a budget per window (`REGISTRATION_LIMIT`, 429 beyond it,
  recorded in the system log), and an attempt that ends with "email
  already in use" spends it too.
- **Login**: identical errors and similar timing for unknown email vs wrong
  password; per-account and per-IP lockout (429) that rotating
  `X-Forwarded-For` cannot dodge; failures and lockouts audited.
- **Client IP**: `X-Forwarded-For` is honoured only from trusted proxies and
  read from the right (rightmost address that is not a trusted proxy), so
  entries supplied by the client cannot spoof the audit-log IP or the rate
  limit key.
- **Sessions**: HttpOnly + SameSite=Lax cookie, Secure over HTTPS (via a
  trusted proxy only), fresh 256-bit token per login, bounded lifetime,
  logout revokes server-side. The database holds a SHA-256 of the token,
  and that stored value does not work as a session.
- **2FA**: password alone is not enough, wrong codes rejected and audited,
  codes cannot be replayed, secret cannot be swapped while enabled, disable
  needs the password.
- **TOTP secret at rest**: sealed and bound to the account; a value copied
  from another account, changed or unreadable accepts no code and does not
  fall back to the password alone; a secret found unsealed keeps working
  and is sealed at startup.
- **Security keys and passkeys**: enrolling and removing need the
  password; a passkey must verify the user; the password alone no longer
  signs in; an answer is refused when it is replayed, was collected on
  another origin, belongs to another account's challenge, comes from an
  unknown key or carries a signature counter that went backwards (copied
  key); every refusal is audited and counts toward the sign-in limit.
  Challenges are single use and expire. Credential records are sealed in
  the database, and an account whose records no longer open cannot sign
  in with the password alone; an administrator's two-factor reset removes
  them. The tests answer the challenges with a software authenticator
  (`backend/softkey_test.go`), so the real verification runs.
- **Profile pictures**: only JPEG, PNG, GIF and WebP by signature, with a
  matching declared type; at most 5 MB and 4096 x 4096 pixels, checked
  from the header before decoding (decompression bombs); uploads are rate
  limited; the stored picture is the server's own 256 x 256 re-encoding
  (appended data and metadata do not survive); only the user's own
  organization can fetch it; the header parsers are run against garbage.
- **Invites**: tokens stored as digests and in no list, single use, expiry, revocation,
  no role but admin or member. The token is a credential: it travels in
  request bodies only, an invitation is revoked by its number, and the
  request log leaves out query strings.
- **Team**: removal rules (owner protected, admins cannot remove admins and
  cannot demote one first, removed users lose their sessions).
- **Input**: unknown JSON fields rejected (mass assignment), cross-tenant
  references refused, SQL/HTML payloads stored verbatim and served as JSON,
  malformed ids/JSON and NUL characters rejected with 400, 1 MB body limit,
  server-side clamps.
- **HTTP**: CSP without inline/eval scripts and, for the application,
  without inline styles (only an optional static website under `/main`,
  `LANDING_DIR`, allows them), `nosniff`, `X-Frame-Options`,
  `Referrer-Policy`, the cross-origin isolation headers (COOP, COEP,
  CORP), `Strict-Transport-Security` when the client came over TLS,
  `no-store` on the API; the one-year cache of stamped assets applies to
  existing files only, never to the page served for an unknown path; no
  path traversal from the static handler; unknown API paths and non-GET
  SPA requests are not answered with 200.
- **Notifications**: a channel's settings and secrets (addresses,
  accounts, recipients, bot tokens, webhook URLs, SMTP passwords, OAuth
  client secrets) are sealed with AES-256-GCM under a key derived from the
  master key and a per-record salt, and bound to the organization: nothing
  but the name and kind is readable in the database, identical channels
  are stored differently, and a record copied to another organization or
  modified does not open. A row in an earlier storage format is brought to
  the current one at startup. Secrets are never returned by the API and
  kept out of delivery errors. Webhooks, the Zabbix API and OAuth token
  URLs must be HTTPS on public addresses, and a mail server must be a
  public address as well; each is checked when the channel is saved and
  again before the connection is made, so nothing is sent to an internal
  service or to cloud metadata unless the operator allows private targets
  (`NOTIFY_PRIVATE_TARGETS`). The error of a mail delivery quotes the mail
  server's own replies and nothing else that answered on the port, and
  "Send test" has a budget per organization. Only owners and admins
  configure channels and rules; members can read them. The evaluator is tested for
  no false positives (blips, gaps without data), hysteresis, reminders and
  flap suppression, plus an end-to-end run from samples to delivery.
- **Import and hosts**: SmokePing import accepts only plain UTF-8 text
  (binary signatures such as PDF/ZIP/ELF, NUL and control bytes, U+FFFD,
  shebang scripts, PHP/HTML script tags are refused), at most 2 MB, 20 000
  lines and 1000 hosts per import, all-or-nothing. Every host address, in
  the import and in the API, must be an IP or host name and can never start
  with "-" (it is passed to fping as an argument); the prober re-checks.
- **Host deletion**: deleting a host removes all its data (samples,
  rollups, alert state); probe, alert and rollup work already running for
  it is dropped without leaving rows or errors behind.
- **Probe profiles**: every member reads them; owners and admins create,
  change and delete them.
- **Reports**: built for a host of the caller's organization only, by a
  POST that is audited; the period is bounded (five minutes to 366 days, a
  million measurements) and a user has a budget of reports. The report is
  markup made by the server and shown by the application as it comes, so
  it is held to more than the application's content policy asks: every
  stored text (names, descriptions, alert messages) is escaped, and there
  is no script, no event handler, no style attribute and no address to
  load anything from. Saved as a file, the same report is sent as an
  attachment with a policy that lets it run nothing; the file name is
  built from the letters, digits, dots, dashes and underscores of the
  host name.
- **Limits**: probe profiles need pings <= interval seconds and packets of
  12-1472 B; with TEST_INSTANCE=yes, 10 hosts per organization by default,
  interval >= 60 s and packets <= 56 B, enforced on create, import and in
  the prober, unless a platform admin exempts the organization.
- **Team sign-in details**: the last sign-in and the second factors of
  teammates are shown to owners and admins only; members see their own.
- **Team roles**: owners and admins switch others between admin and member;
  the owner's role and your own cannot be changed, and the role of an admin
  is changed by the owner only; changes apply at once.
- **Audit log**: read-only through the API, scoped to the organization and
  for owners and admins only (it holds everyone's sign-ins and addresses);
  system events are visible only in the global log.
- **Organization removal**: only a platform administrator, confirmed with
  their password (rate limited, refusals audited) and the organization's
  exact name; never their own organization or one that holds a platform
  administrator. Nothing of the organization is left in any table, its
  users cannot sign in and their sessions are dead, other organizations
  are untouched, and the deletion is recorded in the system log with the
  administrator and client IP.
- **Paged lists**: page size clamped to 1-200, offsets bounded; a page
  never shows another organization's entries.
- **Instance settings**: only a platform administrator turns creating
  organizations off or on, and the change is in the system log. While it
  is off the server refuses to create organizations (nothing is left
  behind, the attempt is audited) and the sign-in page is told to hide the
  form; existing accounts sign in and invitations still work.
- **Turnstile** (with `TURNSTILE_ENABLE`): the sign-in, organization and
  invitation requests need a verified answer; without one nothing else is
  checked, the password included, and no failed attempt is counted. A
  refused answer is audited, an unreachable verification service refuses
  the request, an answer is accepted once. The pass for the second step
  of a two-factor sign-in is issued only after the right password, works
  for that account only and expires. The policy then allows Cloudflare's
  challenge origin for scripts and frames and nothing more; the secret key
  is never sent to the browser. The tests use a stand-in for Cloudflare's
  verification service.
- **Single sign-on** (with a provider configured): a sign-in finds its
  account by the provider's issuer and subject only; an identity that
  merely carries an account's email address opens nothing, and a sign-in
  never connects an identity or creates an account. Connecting and
  disconnecting need the password, an identity belongs to one account, and
  an administrator's password reset removes the connections. The flow is
  bound to the browser that started it (state and cookie), cannot be
  finished twice, by someone else or as the other kind of flow, and
  expires. The ID token is refused when it is unsigned, signed with
  another key, another algorithm or a key that is too short, issued by
  someone else, to another application or tenant, outside the allowed
  Workspace domain, expired, or without the nonce of this flow; the
  authorization code is bound to its flow by PKCE and redeemed once.
  An enrolled second factor is still required, with the same limits on
  guessing. The discovery document must name the expected issuer and
  https endpoints. The client secret, the code and the subject appear in
  no answer and in no log. The tests use a stand-in provider.
- **Zabbix channel**: the API token is stored sealed and never returned
  or logged; the URL must be HTTPS and, unless the operator allows private
  targets, public; answers of the API that mean "not taken" fail the
  delivery; the fields the template reads cannot be forged through host
  or rule names; Zabbix receives every change of an alert's state exactly
  once and nothing else.
- **Maintenance windows**: only owners and admins create, change and
  delete them, within their own organization and its nodes; a window
  covers exactly its scope (a folder with its subtree, never another
  organization's hosts), and a covered host is not evaluated: nothing is
  sent to any channel until the window ends.
- **Acknowledgements**: only an alert that is firing can be acknowledged,
  once, by a member of its organization; the note is one line and is
  escaped per channel; another organization gets 404 for the alert.
- **Route tracing**: the program is run with fixed options and the stored,
  validated address as a single argument after `--`; its output is parsed
  strictly (hop number, address, time) and nothing else is stored or
  shown; a host is traced at most once per pause, a few traces run at a
  time, and only the newest are kept; only hosts of the caller's
  organization can be traced or listed.
- **Interface preferences**: a user changes only their own, only to the
  listed values (unknown fields and values are refused), the change is
  audited, and whatever is stored is reduced to those values before it is
  passed on to the browser.
- **Health endpoint**: answers without a session with nothing but the
  state of the application and its database, is never cached, and turns
  503 without leaking the database error.
- **Platform admin**: the superadmin flag cannot be set through any API;
  blocking a user or organization ends sessions, refuses sign-in (without
  revealing it to password guessers) and stops probing; temporary passwords
  are random, single-display and never logged; owners, yourself and other
  superadmins are protected; admin actions appear in the tenant's own log.

Limits that must hold under pressure (`backend/hardening_test.go`). A
check made by one request at a time does not show what happens when
requests arrive together, when the other end of a connection is hostile,
or when something has no ceiling, so these are tested as such:

- **Requests arriving together**: sign-in attempts, second-factor codes,
  password confirmations, new organizations, hosts against the host limit
  and invitations are sent in parallel; the budget or limit must hold
  exactly as for requests sent one after another, a code or an invitation
  works once, and two folders moved into each other never form a loop.
- **Hostile peers**: a mail server that never stops sending is cut off; a
  notification channel's errors do not repeat what an address answered; a
  stored secret is not sent to a server other than the one it was saved
  for; a mail server on the internet is used only signed in.
- **Ceilings**: sign-in bodies, audit entries, the line of passwords
  waiting to be hashed, chart resolution chosen by the server, objects per
  organization, notifications of a test instance, refusals written to the
  audit log, the evaluator's time per organization, sessions per user.
- **Reports** are laid out in every time zone, including days without a
  midnight.
- **Requests from other sites**: changes are accepted only from the
  application's own origin and only as JSON; over HTTPS the session cookie
  is bound to the host.
- **Probe targets**: where only public addresses are monitored, private
  ones are refused when saved, when imported and at every probe and trace.
- **The database session** runs as a role that is not a superuser, with
  limits on statement time, lock waits and temporary files.

## Procedure for every change

1. **New or changed API route**: register it in `apiRoutes()`
   (`backend/main.go`) **and** add a `securityMatrix` entry
   (`backend/security_test.go`) with:
   - `minRole`: `public`, `member`, `admin` or `superadmin` (platform
     routes live under `/api/admin/` and are registered with `super: true`);
   - `call`: how to make a successful request against a test org;
   - `audit`: the audit action it records (required for anything that is
     not a GET, unless it is marked `reads`);
   - `idor: true` if the path addresses an organization's object;
   - `reads: true` only for a route that changes nothing and is not a GET
     because its input is a credential (it belongs in the body, where logs
     do not keep it).

   `TestEveryRouteIsCovered` fails until this is done.
2. **Every state change is audited**: call `a.audit(...)` on success and
   `a.deny(...)` for refused permission checks. Sensitive actions that
   take a password use `a.checkPassword(...)` (rate limited and audited).
3. **Feature-specific rules** (limits, validation, special permissions,
   anything secret-bearing) get their own `Test...` function next to the
   existing ones. For every limit ask the three questions above: does it
   hold when requests arrive together (reserve before checking, or decide
   and change in one transaction), what if the other side is hostile, and
   what is the ceiling.
4. Run `scripts/security-tests.sh`; it must pass before the change is
   committed or deployed.
5. In the pull request, tick the security checklist from the template.

## Deployment settings that matter

- `TRUSTED_PROXIES` (comma-separated CIDRs or addresses): peers whose
  `X-Forwarded-For` / `X-Forwarded-Proto` are believed. The default is
  loopback and private ranges (reverse proxy or tunnel on the same host or
  LAN). If the app is reachable directly from the internet through such an
  address range, narrow it to the proxy's address. Each trusted proxy must
  append the address it received the request from (nginx
  `$proxy_add_x_forwarded_for`, HAProxy `option forwardfor`); behind a CDN
  such as Cloudflare, add the CDN's published ranges as well.
- Serve over HTTPS through the proxy so the session cookie gets `Secure`.
- `NOTIFY_PRIVATE_TARGETS` stays off on an instance shared with
  organizations you would not let into your internal network: with it on,
  every owner and admin can make the server call private addresses.
- `PROBE_PRIVATE_TARGETS=no` on an instance open to people you do not
  know: hosts must then have public addresses (`TEST_INSTANCE=yes` implies
  it).
- `REGISTRATION_LIMIT` (default 10) bounds the organizations one client
  address can create in 15 minutes; on an instance open to the internet add
  Turnstile, or close registration once your organization exists.

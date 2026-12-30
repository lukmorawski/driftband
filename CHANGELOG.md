# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.5.0] - 2026-12-30

Hardening after a full security audit: limits that hold when requests
arrive together, ceilings for what had none, and stricter handling of
other servers and other sites. Changes that need a look before upgrading
are in bold.

### Security
- Sign-in attempts are counted before they are checked, so attempts sent
  at once count like attempts sent one after another; the same goes for
  second-factor codes, password confirmations, new organizations and the
  host limit. The budget of an account is per client network (an IPv4
  address or an IPv6 /64), so a few wrong guesses at an account from one
  place do not lock its owner out from another; a wider budget covers the
  account from everywhere, and second-factor codes have one of their own. A code and an invitation work once, also when presented
  by several requests at the same time.
- At most 32 passwords wait to be hashed; beyond that a request is
  answered at once with 503. Sign-in requests are limited to 64 KiB, and
  an address or password longer than the allowed length is refused before
  anything is looked up or written down.
- Audit entries have a maximum size, refusals and blocked sign-ins are
  noted a bounded number of times per window, failed Turnstile checks have
  a budget per client network, and the audit log is kept for 400 days
  (`AUDIT_RETENTION_DAYS`, `0` for ever).
- **Over HTTPS the session cookie is named `__Host-dband_session`**, which
  browsers accept only from the application's own host. Everybody signs in
  once after the upgrade. Requests that change something are accepted only
  from the application's own pages and only as JSON.
- Changing the address, the second factor or a single sign-on connection
  signs the account out everywhere else, as a password change does; a
  user keeps the 20 newest sessions; Settings, Account has "Sign out
  everywhere else".
- A password that every guessing list starts with, or that is the
  account's own address, is refused. Addresses with invisible characters
  are refused; names and descriptions are stored without control and
  direction characters.
- A password set by a platform administrator is temporary: it works for
  24 hours and the user sets their own before anything else.
- Invitations are stored as digests of their tokens (pending ones carry
  over). The link is shown when it is generated and not again; the list
  shows who invited. An invitation is withdrawn when its author is removed
  or stops being an admin. An organization has at most 50 pending.
- **Hosts and folders are deleted by owners and admins.** Members still
  add, edit and move them.
- Moving folders, adding hosts and importing run under one lock per
  organization: the tree cannot be given a loop and the host limit cannot
  be exceeded by requests sent together. Every query that walks the tree
  ends on any data.
- The chart API bounds the resolution: a client cannot ask for a finer
  one than the widest chart shows. An organization reads three chart series at a time.
- Reports are laid out correctly in time zones where a day has no
  midnight.
- A probe that is restarted (its host or profile edited) waits for the
  rest of its interval, its fping ends with it, and at most 256 run at a
  time. fping and traceroute get none of the server's settings in their
  environment.
- `PROBE_PRIVATE_TARGETS=no` accepts and probes only hosts with public
  addresses: names are resolved by the application and the checked address
  is what is probed and traced. **It is the default with
  `TEST_INSTANCE=yes`: hosts with private addresses on such an instance
  are no longer probed unless `PROBE_PRIVATE_TARGETS=yes` is set.**
- **An email channel for a mail server on the internet must sign in
  (password or OAuth 2.0) on port 465 or 587.** A relay that takes mail
  without signing in is for your own network: set
  `NOTIFY_PRIVATE_TARGETS=yes` before you upgrade if you use one.
- What a mail server sends during a delivery is limited to 256 KiB. When
  the server of a channel changes, its stored password or token has to be
  entered again. Errors of deliveries to an address somebody typed in are
  the status code and a fixed text. Outbound connections are closed after the request.
- An acknowledgement is announced to the channels once per incident.
  Notifications are sent by a bounded number of workers; an organization
  on a test instance can send 200 in 15 minutes.
- An organization can have 500 alert rules, 100 channels, 100 probe
  profiles and 2000 folders. The alert evaluator gives every organization
  a share of time per pass.
- The application's database sessions have limits (statement 5 minutes,
  lock wait 30 seconds). When the role in `DATABASE_URL` is a superuser,
  temporary files are limited to 2 GB too and statements run as
  `driftband_app`, a role without access to the server's files and
  programs. `scripts/upgrade-postgres.sh` and the documented restore leave
  access rights out of the restore; the application grants them at start.
- The HTTP server limits the time a request may take to arrive and its
  answer to be taken. A maintenance window must end before 2100. A
  stamped asset is cached for a year only under its real content hash.
  Request paths are written to the log without control characters, and
  `X-Forwarded-For` entries with a port are understood.

### Changed
- `docker-compose.yml`: the application container has a memory ceiling of
  2 GB and a ceiling of 2048 processes (`APP_MEMORY_LIMIT`,
  `APP_PIDS_LIMIT`); the database container drops the capabilities it does
  not need and has a ceiling of 512 processes (`DB_PIDS_LIMIT`).
- API: `GET /api/invites` returns `created_by` and no token;
  `PATCH /api/admin/orgs/{id}/limits` keeps the host limit when
  `host_limit` is left out; `POST /api/account/sessions/end-others` is
  new; an unknown path under `/.well-known/` answers 404.
- A report opened from its address is created when the reader asks for
  it.
- The scanners of the test suite get the image as an archive and a copy
  of the tracked files, not the Docker socket and the working directory.

## [0.4.0] - 2026-12-28

Host reports, and hardening of the application, its defaults and the
release pipeline: more than twenty security improvements, each covered by
tests. Two changes need a look before upgrading; they are in bold.

### Added
- Reports: the Report button of a host on the dashboard asks for a period
  (five minutes to 366 days) and opens a page about it, with the way back
  to the dashboard above. The report holds the availability, packet loss
  and round-trip times of the period, how long the host was unreachable,
  lost packets or answered slowly, every incident with its start, end and
  duration, a chart, a breakdown by hour, day or week, and the alerts
  sent, maintenance windows and routes traced in that time. It can be
  printed, and saved as one HTML file that needs nothing else to be read
  or sent on. Everyone in the organization can create reports; each is
  noted in the audit log.

### Security
- The mail server of an email channel must have a public address, like
  the address of a webhook, unless `NOTIFY_PRIVATE_TARGETS=yes`. The rule
  applies when a channel is saved and before every connection. **If your
  mail relay has a private address, set `NOTIFY_PRIVATE_TARGETS=yes`
  before you upgrade**: without it the channel stops delivering, with
  "refusing to connect to a private address" in the notification history.
- Connections of notification channels to a private address are refused
  before they are attempted. "Send test" has a budget of 30 messages per
  organization in 15 minutes, and a failed mail delivery reports the mail
  server's own reply or a fixed text.
- Invitation tokens travel in request bodies only, and an invitation is
  revoked by its number. The request log of the application leaves out
  query strings.
- The role of an admin is changed by the owner only.
- The audit log of an organization is read by its owners and admins.
- Probe profiles are created, changed and deleted by owners and admins;
  members read them.
- One client address can create at most 10 organizations in 15 minutes
  (`REGISTRATION_LIMIT`, `0` for no limit); the name and the email of a
  new account have a maximum length, and at most four passwords are hashed
  at a time.
- Sessions are stored as SHA-256 digests of their tokens. Open sessions
  carry over: nobody is signed out by the upgrade.
- Clients that came over HTTPS get `Strict-Transport-Security`.
- The one-year cache lifetime of stamped assets applies to files that
  exist, not to the page served for an unknown path.

### Changed
- `docker-compose.yml` publishes port 8080 on `127.0.0.1` instead of every
  interface, which is where a reverse proxy on the same machine connects.
  **If a proxy on another host, or people directly, reach the application
  on that port, set `BIND_ADDRESS` in `.env`** to the address of the
  interface they use (Reverse proxy and HTTPS in the configuration guide).
- API: `POST /api/auth/invite-info` takes the token in the body (it was a
  GET with a query parameter); `DELETE /api/invites/{id}` takes the
  invitation's number, which `GET /api/invites` and `POST /api/invites`
  now return; an invitation with a role other than `admin` or `member` is
  refused instead of being created for a member.
- The release workflow moves the tags `X.Y`, `X` and `latest` only to the
  newest release of their line, refuses a tag that is not on `main`,
  publishes for each platform the build that was smoke-tested, reads the
  Docker Hub credentials from an environment limited to version tags, and
  repeats the check of a new signature until the registry lists it.
- Zabbix template 7.0-2: the description of the item names the `route`
  field.
- The scanners of the test suite (Trivy, gitleaks, OWASP ZAP, gosec,
  govulncheck) run at pinned versions (`scripts/tools.sh`), and gitleaks
  scans the test files like every other file.
- Wording in the interface: one spelling throughout, "host or folder" in
  the dashboard dialogs, clearer messages about passwords. Date and time
  fields follow the theme.

### Fixed
- A folder no longer stores an address sent with it.
- Signing out drew the sign-in page twice.

## [0.3.1] - 2026-12-27

### Added
- Published images are signed with cosign by the release workflow
  (keyless, the certificate names the workflow and the tag). SECURITY.md
  shows how to verify one.

### Security
- The image is rebuilt with the current Alpine 3.25 packages, which brings
  the fixes for BusyBox published after 0.3.0. Nothing in Driftband's own
  code was affected.

### Changed
- Dependencies: pgx 5.14.1 and golang.org/x/crypto 0.62.0; Playwright
  1.66.1 for the browser tests.

## [0.3.0] - 2026-12-09

### Added
- The host menu of the dashboard can be sorted (your own order, name,
  address, problems first) and filtered by name, address or description,
  and comes in three layouts: tree, accordion and list. Folders show the
  health of their worst host and how many hosts they hold. The layout and
  the order the menu starts in are settings of the account (Settings,
  Account, Host menu).
- Maintenance windows (Settings, Notifications): planned work for all
  hosts, a folder or one host, with a start and an end. While a window is
  active its hosts are not evaluated: nothing alerts, nothing recovers, no
  reminder is sent and Zabbix gets no change. Afterwards the rules look at
  them afresh.
- Acknowledging an alert (Active Alerts): anyone in the organization can
  take a firing alert, with an optional note. The rule's channels are told
  once, the reminders of that incident stop, and the acknowledgement ends
  when the alert recovers.
- Route tracing: a rule can trace the route to the host when it starts
  alerting, and the alert then says where the answers stop and whether the
  path changed since the last trace that reached the host. Any host can be
  traced on request (the Route button on the dashboard and on Active
  Alerts). `TRACE_FIRST_HOP` leaves the operator's own network out of the
  traces; `TRACEROUTE=no` turns tracing off. The image now includes
  `traceroute`.

### Changed
- Folders in the host menu start closed. The branch visited last opens
  again on the next visit, with its host or folder selected.
- Dialogs stay open until they are closed with their buttons, the cross in
  the corner or Escape. A click next to a dialog no longer closes it, so
  a slip of the pointer cannot discard what was typed.
- Dependencies: golang.org/x/crypto 0.61.0, x/image 0.49.0, x/sys 0.51.0
  and x/text 0.45.0.

### Security
- The image is built with Go 1.27.5, which brings the fixes for the Go
  standard library published after 0.2.1. None of them was reachable from
  Driftband's code.

## [0.2.1] - 2026-12-07

### Security
- The image is rebuilt on Alpine 3.25 with the current packages, which
  brings the security fixes for OpenSSL and BusyBox that came out after
  0.2.0. Nothing in Driftband's own code was affected.

### Changed
- The compose file, the documentation and the tests use PostgreSQL 19.
  PostgreSQL 18 keeps working: an existing installation needs no change.
  To move one to PostgreSQL 19, change the image tag and run
  `scripts/upgrade-postgres.sh` before the next `docker compose up` (see
  Upgrading in the configuration guide). Without that step PostgreSQL 19
  does not start: it refuses a volume that holds the data of version 18.
- Dependencies: golang-jwt 5.4.0 and golang.org/x/crypto 0.60.0;
  Playwright 1.65.2 for the browser tests.

### Fixed
- `scripts/upgrade-postgres.sh` could not upgrade from PostgreSQL 18: the
  new server refused to start next to the old version's data directory.
  The script now sets that directory aside (renamed, not deleted) before
  it starts the new server.

## [0.2.0] - 2026-11-27

### Added
- Single sign-on with Google and Microsoft Entra ID (OpenID Connect,
  authorization code flow with PKCE), off until configured
  (`SSO_GOOGLE_...`, `SSO_ENTRA_...`). People connect their account in
  Settings, Account, confirming with the password; a sign-in finds its
  account by the provider's subject only, never by email address, and no
  account is created by a sign-in. An account's second factor is still
  asked for. An administrator's password reset removes the connections.
- Zabbix as a notification channel: alerts open and close problems in
  Zabbix 7.0 or later through its API (`history.push`), with a template to
  import (`docs/zabbix`). Zabbix follows the state of an alert: it gets
  every change, also from rules without recovery notices, and no reminders.
- `NOTIFY_PRIVATE_TARGETS`: an operator who trusts every organization on
  the instance can let notification channels reach private addresses.
  HTTPS stays required.
- A "What's new" link in the footer.

### Fixed
- With Turnstile off, the sign-in, organization and invitation forms
  showed the word "null" above their button.

### Changed
- Documentation: single sign-on, notifications to internal systems and
  private certificate authorities, Zabbix.

## [0.1.1] - 2026-11-22

### Added
- Cloudflare Turnstile on the sign-in, organization and invitation forms,
  off by default (`TURNSTILE_ENABLE`, `TURNSTILE_SITE_KEY`,
  `TURNSTILE_SECRET_KEY`). The server verifies the answer before it checks
  anything else; a two-factor sign-in is challenged once.
- Admin, Settings: a platform administrator can turn off creating
  organizations. The sign-in page then offers only signing in, and new
  people join through invitations.
- `GET /api/health` for load balancers and monitoring: 200 when the
  application and its database are available, 503 otherwise.

### Changed
- The container health check uses `/api/health` instead of `/robots.txt`,
  so a container whose database is gone is reported as unhealthy.
- Documentation: reverse proxy examples for nginx, Apache, HAProxy and
  Traefik (the application has no TLS of its own, by design), accounts and
  invitations, Turnstile, monitoring, and a notice on responsible use.

## [0.1.0] - 2026-11-22

First public release.

### Measurements
- Smoke graphs: the distribution of round-trip times as percentile bands,
  a median line coloured by packet loss, a loss strip, legend statistics,
  drag to zoom, synchronised cursors, live mode and a classic view.
- Probing with fping over IPv4 and IPv6, by address or host name. Probe
  profiles set the interval, the pings per cycle and the packet size; new
  hosts take the default profile.
- Long time ranges are served from 5-minute and hourly rollups; each
  organization keeps 1, 2 or 3 years of history.
- Host tree with folders and hosts, arranged with drag and drop.
- SmokePing import: paste a `Targets` configuration to recreate its folders
  and hosts. Plain text only, validated, all or nothing.
- Active Alerts page, usage view with stored measurements per host, data
  size, growth and a storage forecast.

### Alerts
- Rules on packet loss or median latency for a host, a folder or the whole
  organization, with hold times, a lower recovery threshold, reminders and
  flap suppression.
- Notifications through Telegram, Slack, Microsoft Teams and email (SMTP
  with STARTTLS or TLS, password or OAuth 2.0 client credentials, with a
  Microsoft 365 preset), a test button per channel and a delivery log.

### Accounts and security
- Organizations with owner, admin and member roles, single-use invite
  links, team management with last sign-in and second factors shown to
  owners and admins, profile pictures.
- Argon2id password hashing, rate-limited sign-in and password
  confirmations, sessions in HttpOnly SameSite cookies.
- Two-factor sign-in with hardware security keys and passkeys (WebAuthn)
  or TOTP codes with replay protection.
- Notification channels, TOTP secrets and security-key records are
  encrypted at rest with a per-record salt (AES-256-GCM, keys derived with
  HKDF-SHA256) and bound to their owner.
- Strict Content Security Policy without inline scripts or styles,
  cross-origin isolation headers, SSRF-checked webhooks.
- Audit log of every action, including failed sign-ins and refused
  operations.
- Platform administration: organizations and users, blocking, password
  and two-factor resets, host limits, organization removal, database usage
  and a global audit log.
- Optional limits for a public demo instance (`TEST_INSTANCE`).

### Operations
- Container image for `linux/amd64` and `linux/arm64`: non-root user, no
  Linux capabilities, read-only root filesystem, health check, SBOM and
  provenance attestations.
- PostgreSQL 18; the schema is applied at start.
  `scripts/upgrade-postgres.sh` moves the data to a new PostgreSQL major
  version.
- Test suite on four layers: backend with the security matrix over every
  API route, supply chain scanning, browser tests and OWASP ZAP.

[Unreleased]: https://github.com/lukmorawski/driftband/compare/v0.5.0...HEAD
[0.5.0]: https://github.com/lukmorawski/driftband/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/lukmorawski/driftband/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/lukmorawski/driftband/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/lukmorawski/driftband/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/lukmorawski/driftband/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/lukmorawski/driftband/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/lukmorawski/driftband/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/lukmorawski/driftband/releases/tag/v0.1.0

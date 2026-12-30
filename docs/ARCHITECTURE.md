# Architecture

Driftband is two containers: the application (one Go binary that also
serves the web interface) and PostgreSQL. There is no message queue, no
cache and no separate worker process; everything below runs inside the one
binary.

```
                 browser
                    |  HTTPS (your reverse proxy)
                    v
  +-------------------------------------------+
  |  driftband container                      |
  |                                           |
  |  HTTP server --- JSON API (/api/...)      |
  |       |      \-- web interface (static)   |
  |       |      \-- health (/api/health)     |
  |       |                                   |
  |  prober manager --> fping (one process    |      ICMP echo
  |       |             per host and cycle) --------------------> your hosts
  |  rollup worker                            |
  |  alert evaluator --> notification senders -----> Telegram, Slack,
  |       \----------> traceroute (on alert) |      Teams, SMTP, Zabbix
  |  housekeeper                              |
  +-----------------------|-------------------+
                          v
                     PostgreSQL
```

## Repository layout

| Path | Contents |
|---|---|
| `backend/` | the Go application: API, background workers, schema, tests |
| `web/` | the web interface: plain ES modules, no framework, no build step in development |
| `scripts/` | test runners, the asset stamping step of the image build, the PostgreSQL upgrade |
| `tests/e2e/` | browser tests (Playwright) and the stand-in single sign-on provider they use |
| `tests/owasp/` | OWASP ZAP rules and the OpenAPI description used by the API scan |
| `licenses/` | license texts of the bundled web components |
| `docs/` | this documentation, the Docker Hub overview and the Zabbix template |
| `Dockerfile`, `docker-compose.yml` | the image build and a ready stack |

## The path of a measurement

1. **Prober manager** (`prober.go`). Keeps one goroutine per host and
   compares them with the database every 20 seconds and right after a host
   or profile is edited. Each goroutine ticks at the interval of the host's
   probe profile and runs one cycle: `fping -C <pings> -b <size> -p 200 -q
   <address>`, which sends the pings 200 ms apart and prints every
   round-trip time. fping runs as a separate process without privileges
   (unprivileged ICMP sockets). The address is validated before it is
   stored and again here, and can never begin with `-`.
2. **Samples** (`samples` table). One row per cycle: the time, pings sent
   and received, and the array of round-trip times. Nothing is averaged at
   this point, which is what makes percentile bands possible. A cycle
   takes about 370 bytes; one host probed every minute is roughly 190 MB a
   year.
3. **Rollup worker** (`rollup.go`). Every 5 minutes it summarises the
   completed hours of each host into two tiers, 5-minute and 1-hour
   buckets (`sample_rollups`). A bucket stores nine percentiles of all
   round-trip times pooled across the bucket (not an average of cycle
   percentiles) and the counters needed to compute loss and median
   statistics exactly. A watermark per host (`rollup_state`) records how
   far the rollups are complete.
4. **Series API** (`series.go`, `GET /api/series`). The chart asks for a
   time window and the number of columns it can draw. Short windows are
   answered from raw cycles, pooled into buckets when there are more
   cycles than columns; long windows come from the rollup tier that fits,
   with a raw tail for the latest period the rollups do not cover yet.
   Statistics for the legend are computed over every cycle of the window,
   not over the downsampled points.
5. **Chart** (`web/js/chart.js`). Draws the bands, the median line coloured
   by loss and the loss strip with [uPlot](https://github.com/leeoniya/uPlot)
   on a canvas; zoom, synchronised cursors and live refresh are handled in
   the browser.
6. **Housekeeper** (`housekeeper.go`). Once at start and then daily it
   deletes samples and rollups older than each organization's retention
   (1, 2 or 3 years), clears expired sessions and invitations and removes
   audit entries older than the instance keeps them.

## Alerts and notifications

The **alert evaluator** (`alerts.go`) runs every 30 seconds. For each rule
it measures every host in the rule's scope (one host, a folder with its
subtree, or the whole organization) over a short lookback of a few probe
cycles, on packet loss or median latency. A rule fires only after the
threshold has been exceeded for its hold time and resolves only after the
value has stayed under a lower recovery threshold for the recovery time
(hysteresis). Repeated changes within a window mark the pair as flapping:
one message is sent and further ones are held back until the state is
stable. A period without samples neither fires nor resolves.

**Maintenance windows and acknowledgements** (`maintenance.go`). A host
inside an active window is left out of the evaluation altogether, so
nothing fires, recovers or reminds for it, and its hold times start over
when the window ends. An acknowledgement marks one firing alert as taken:
the rule's channels are told once, reminders stop, and it is cleared when
the alert recovers.

**Route tracing** (`trace.go`). A rule with the option on traces the route
to the host when its state changes: `traceroute` in ICMP mode, as a
separate process without privileges, one probe per hop. The alert carries
where the answers stop and, compared with the last trace that reached the
host, where the path changed. Traces can also be asked for per host; they
are rate limited, and the operator can cut off the first hops
(`TRACE_FIRST_HOP`) or turn tracing off.

**Reports** (`report.go`, `report.html.tmpl`). A report shows what
happened to a host over a period of up to 366 days. It is built on request
from the raw cycles of that period, not from the rollups: each cycle is
classed as fine, unreachable (no reply), lossy (some replies missing) or
slow (median above twice the period's typical round-trip time and at least
10 ms over it), and stands for the time until the next one. Affected cycles
that follow each other form an incident; a pause between two cycles of
more than three intervals is a period without measurements and is not held
against the host. The server renders the report as markup with an SVG
chart: every stored text escaped, no script, no style attribute and no
address of anything, so the application shows it as a page of its own
(`#/report`, styled by the application in both themes) without loosening
its content policy. The same markup, wrapped with its own styles, is the
file a report can be saved as. A report reads at most a million cycles,
two are built at a time, and a user has a budget of them.

**Notification channels** (`notify.go`) are Telegram, Slack, Microsoft
Teams (Workflows webhook), email over SMTP with a password or OAuth 2.0
client credentials, and Zabbix. Webhook, token and Zabbix URLs must be
HTTPS on public addresses; the address is checked again when the
connection is made, so a DNS answer that changes cannot redirect a request
to an internal service. An operator who trusts every organization on the
instance can allow private addresses (`NOTIFY_PRIVATE_TARGETS`). Every
delivery is recorded in the delivery log.

**Zabbix** (`zabbix.go`) is a channel of a different kind: it receives the
state of an alert, not the messages. Each change (alerting, recovered) is
pushed as one JSON value to a trapper item through the Zabbix API
(`history.push`); the template in [`docs/zabbix`](zabbix/README.md) turns
the values into problems that open and close with the alert.

## Accounts, tenants and access

- **Organizations** are isolated tenants. Every table that holds tenant
  data carries the organization id and every query filters on it; another
  organization addressing your objects gets "not found".
- **Accounts** come into being in two ways only: creating an organization
  on the sign-in page (the creator becomes its owner) or accepting a
  single-use invitation from an owner or admin. A platform administrator
  can turn the first way off for the whole instance (`instance.go`, kept
  in `app_settings`); the sign-in page then offers signing in and nothing
  else.
- **Roles**: owner, admin, member. Members add, edit and move hosts and
  folders, acknowledge alerts and read everything else except the audit
  log; owners and admins also delete hosts and folders (the measurements
  go with them), manage probe profiles, the team and invitations, imports, retention,
  alert rules and notification channels, and read the audit log. A
  **platform administrator** (a flag set only in the database, never
  through the API) sees all organizations, can block or delete them, set
  host limits and change the instance settings.
- **Passwords** are hashed with Argon2id (64 MB, unique salt). Sessions
  are random 256-bit tokens in an HttpOnly, SameSite cookie, valid for 30
  days and revocable on the server, which stores only their SHA-256.
- **Two-factor sign-in** (`totp.go`, `webauthn.go`): TOTP codes with
  replay protection, hardware security keys and passkeys (WebAuthn).
  Enrolled factors are a second step after the password.
- **Single sign-on** (`sso.go`, optional): OpenID Connect with Google and
  Microsoft Entra ID, the authorization code flow with PKCE, state and
  nonce. The state is bound to the browser by a cookie; the provider
  answers to the web interface, which hands the code to the API. The
  server redeems it and verifies the ID token (signature against the
  provider's keys, issuer, audience, expiry, nonce, tenant or Workspace
  domain). An identity opens only the account its owner connected it to
  (`user_identities`: provider, issuer and subject); nothing is matched by
  email address and no account is created by a sign-in. It replaces the
  password only: enrolled second factors are still asked for.
- **Rate limiting** (`ratelimit.go`): failed passwords and codes are
  counted per account, per account and client network, and per client
  network in a 15-minute window, in memory. An attempt is reserved before
  it is checked.
- **Turnstile** (`turnstile.go`, optional): with `TURNSTILE_ENABLE` the
  sign-in, organization and invitation requests must carry the answer of
  a Cloudflare Turnstile widget. The server verifies it with Cloudflare
  before it reads anything else of the request, so no password is checked
  for a client that did not pass. A two-factor sign-in is checked once:
  the answer to a correct password carries a short-lived pass, bound to
  the account, for the request that brings the second factor.
- **Audit log** (`audit.go`): every state change, failed sign-in and
  refused permission check is written with the user and client address.
  Organizations read their own log; events without an organization are
  visible to platform administrators only.

## Secrets at rest

`secrets.go` seals what must not be readable in the database: whole
notification channels (addresses, accounts, tokens, passwords), TOTP
secrets and WebAuthn credential records. Each record gets a random salt;
its key is derived from the master key (`SECRET_KEY`) and that salt with
HKDF-SHA256, and the data is encrypted with AES-256-GCM. What the record is
and whom it belongs to is authenticated with it, so a value copied to
another row does not open. An account whose stored second factor can no
longer be opened cannot sign in with the password alone.

## HTTP server

`main.go` and `http.go` register every API route in one table
(`apiRoutes()`); the test suite refuses a route that has no entry in the
security matrix. All responses carry a Content Security Policy without
inline scripts or styles, `nosniff`, frame denial and the cross-origin
isolation headers; API responses are never cached. The policy allows the
application's own origin only; with Turnstile on it additionally allows
Cloudflare's challenge origin for scripts and frames.

The server speaks plain HTTP and has no TLS: it is meant to run behind a
reverse proxy that terminates HTTPS (see the
[configuration guide](CONFIGURATION.md#reverse-proxy-and-https)).

`GET /api/health` (`instance.go`) is the endpoint for load balancers and
monitoring: 200 when the database answers, 503 when it does not, no
session needed and nothing else disclosed. The image's health check uses
it. The client address is
taken from `X-Forwarded-For` only when the request comes from a trusted
proxy. JSON bodies are limited to 1 MB and unknown fields are rejected.

The web interface is served from `WEB_DIR` as static files with a fallback
to `index.html` for client-side routes. The image build bundles and
minifies the scripts and stamps every asset URL with a content hash, so
assets are cached for a year and a new build is picked up at once.
Optionally a static website can be served under `/main` (`LANDING_DIR`).

## Web interface

`web/main.js` is the entry point; `web/js/api.js` wraps the API,
`web/js/ui.js` holds the small DOM helper everything is built with, and
each screen is one module in `web/js/views/` (dashboard and its host
menu, alerts, notifications, settings, usage, administration, sign-in,
help). Interface preferences (the layout and order of the host menu) are
kept with the account (`users.prefs`); what is open in the menu and the
node visited last stay in the browser. The only
third-party code in the browser is uPlot and a QR code generator, both
vendored in `web/vendor/`; the interface makes no requests to other
origins.

## Database

PostgreSQL 19. The schema (`backend/schema.sql`) is embedded in the binary
and applied at every start; all statements are idempotent, so starting a
newer version upgrades the schema in place.

| Tables | Purpose |
|---|---|
| `organizations`, `users`, `sessions`, `invites` | tenants, accounts, sign-in state |
| `webauthn_credentials`, `webauthn_challenges`, `user_avatars` | second factors and profile pictures |
| `user_identities` | single sign-on: the provider identities accounts are connected to |
| `probe_profiles`, `nodes` | probe settings and the tree of folders and hosts |
| `samples`, `sample_rollups`, `rollup_state` | measurements and their summaries |
| `alert_rules`, `alert_state`, `notify_channels`, `notify_log` | alerting |
| `maintenance_windows`, `host_traces` | planned work, traced routes |
| `audit_log`, `db_size_history`, `app_settings` | audit trail, storage trend, instance settings |

The two measurement tables have their own autovacuum settings so that the
space of a deleted host is reused within about a minute.

## Container image

The image is Alpine with the binary, the web interface, fping, traceroute
and the license texts. It runs as a fixed non-root user (uid 10001), needs no
Linux capabilities, works with a read-only root filesystem and has a
built-in health check. The build is multi-stage: the Go binary is
cross-compiled for the target platform, the web assets are bundled with
esbuild, and only the results are copied into the runtime stage.

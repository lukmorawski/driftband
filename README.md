# Driftband

[![CI](https://github.com/lukmorawski/driftband/actions/workflows/ci.yml/badge.svg)](https://github.com/lukmorawski/driftband/actions/workflows/ci.yml)
[![Docker image](https://img.shields.io/docker/v/lukmorawski/driftband?sort=semver&label=docker)](https://hub.docker.com/r/lukmorawski/driftband)
[![License: AGPL v3](https://img.shields.io/badge/license-AGPL--3.0--or--later-blue.svg)](LICENSE)

**Self-hosted smoke graphs for ICMP latency and packet loss.**

Driftband pings your hosts on a schedule and draws every round-trip time as
shaded percentile bands around a median line coloured by packet loss, the
picture made famous by [SmokePing](https://oss.oetiker.ch/smokeping/).
It runs as one container next to PostgreSQL and is configured entirely in
the browser.

![Driftband smoke graphs](https://driftband.app/assets/img/shot-dashboard-dark.webp)

- **Smoke graphs**: percentile bands, loss-coloured median, drag to zoom,
  synchronised cursors, live mode, dark and light themes.
- **Host menu** with folders and the health of every host and folder: three
  layouts (tree, accordion, list), sorting (your own order by drag and
  drop, name, address, problems first) and a filter; per-host probe
  profiles (interval, pings per cycle, packet size) and import of a
  SmokePing `Targets` configuration.
- **Alerts** on packet loss or latency with hold times, hysteresis and flap
  suppression, delivered to Telegram, Slack, Microsoft Teams or email, or
  mirrored as problems in [Zabbix](docs/zabbix/README.md).
- **Working with alerts**: acknowledge an alert so the team knows who has
  it and its reminders stop; maintenance windows keep planned work from
  alerting at all.
- **Route tracing**: a rule can trace the route to a host when it starts
  alerting, so the alert says where the answers stop and whether the path
  changed; any host can be traced on request.
- **Reports**: what happened to a host over a period you choose, on one
  page: its availability, the time spent unreachable, losing packets or
  answering slowly, and every incident with its start, end and duration
  ([more below](#reports)).
- **Organizations and roles**, invitations, single sign-on with Google and
  Microsoft Entra ID, two-factor sign-in (security keys, passkeys, TOTP),
  an audit log of every action.
- **Years of history**: long ranges are served from 5-minute and 1-hour
  rollups; each organization keeps 1, 2 or 3 years.

Driftband is a new implementation in Go and JavaScript. It reuses
SmokePing's idea, not its code (see [NOTICE](NOTICE)).

Website: <https://driftband.app>. New features and fixes of every release:
[What's new](https://driftband.app/whats-new/). To try it without
installing anything, use the public test instance at
<https://test.driftband.app> (10 hosts per organization).

## Reports

Select a host on the dashboard, press **Report** and choose a period, from
five minutes to a year. The report opens with its conclusion in one
sentence, followed by the figures behind it: availability, packet loss, the
typical round-trip time, and how long the host was unreachable, lost
packets or answered slowly. A chart shows the whole period with a lane for
each kind of problem, and every incident is listed with its start, its end
and its duration, counted from every single measurement.

<p>
  <a href="https://driftband.app/#reports"><img src="https://driftband.app/assets/img/shot-report.webp" width="49%" align="top" alt="A Driftband report for Google Public DNS over one month: availability, packet loss, typical round-trip time, the time with each kind of problem and a chart of the period"></a>
  <a href="https://driftband.app/#reports"><img src="https://driftband.app/assets/img/shot-report-incidents.webp" width="49%" align="top" alt="The incidents of the report: the five longest first, then every incident with its start, end, duration, kind of problem and packet loss"></a>
</p>

The report can be printed, or saved as a single HTML file that opens in any
browser and can be sent on. The one in the pictures is real, Google Public
DNS measured once a minute for a month:
[open the sample report](https://driftband.app/sample-report.html).

## Quick start

You need Docker with the Compose plugin. Save
[`docker-compose.yml`](docs/dockerhub/README.md#quick-start) from the image
documentation, then:

```bash
printf 'DB_PASSWORD=%s\nSECRET_KEY=%s\n' "$(openssl rand -hex 24)" "$(openssl rand -hex 32)" > .env
chmod 600 .env
docker compose up -d
```

Open <http://localhost:8080> and create your organization: you become its
owner, and everyone else joins it through an invitation link. Until you
turn it off, anyone who reaches the sign-in page can create an organization
of their own, separate from yours; on a private instance close that door
once yours exists ([Accounts and registration](docs/CONFIGURATION.md#accounts-and-registration)).
The port is published on this machine only. For anything beyond a trial,
put a reverse proxy with HTTPS in front (the application has no TLS of its
own, by design) and read the [configuration guide](docs/CONFIGURATION.md):
it has examples for nginx, Apache, HAProxy and Traefik.

To build from this repository instead of pulling the image:

```bash
cp .env.example .env     # set DB_PASSWORD and SECRET_KEY
docker compose up -d --build
```

## Documentation

| | |
|---|---|
| [Configuration](docs/CONFIGURATION.md) | every setting, reverse proxy examples, registration and invitations, single sign-on, Turnstile, route tracing, monitoring, backups, upgrades |
| [Zabbix](docs/zabbix/README.md) | Driftband alerts as problems in Zabbix, with the template to import |
| [Architecture](docs/ARCHITECTURE.md) | the components of the system and how a measurement travels through them |
| [Docker image](docs/dockerhub/README.md) | compose file, tags, container hardening |
| [Testing](TESTING.md) | the four test layers and how to run them |
| [Security testing](SECURITY-TESTING.md) | what the security suite guarantees and how to extend it |
| [Security policy](SECURITY.md) | reporting a vulnerability |
| [Contributing](CONTRIBUTING.md) | development setup, sign-off, releases |
| [Changelog](CHANGELOG.md) | what changed in each release; the highlights are on [What's new](https://driftband.app/whats-new/) |

## Security

- Every API route is covered by an automated security suite: who may call
  it, that other organizations cannot reach its objects, and that every
  change lands in the audit log. Browser tests, an OWASP ZAP scan and
  dependency, image and secret scans run with it before each release
  ([Testing](TESTING.md), [Security testing](SECURITY-TESTING.md)).
- The container runs as a non-root user without Linux capabilities, on a
  read-only root filesystem.
- Published images carry an SBOM and build provenance and are signed with
  cosign by the release workflow; [SECURITY.md](SECURITY.md) shows how to
  verify one, and how to report a vulnerability.

## Responsible use

Driftband sends ICMP echo requests to the hosts you configure. Probe only
hosts and networks that you own or have explicit permission to measure.

The software is provided as it is, without warranty of any kind (see the
[license](LICENSE)). The author accepts no responsibility for misuse or
hostile use of it, in particular for probing or mapping networks that the
person running it does not own or administer. Whoever operates an instance
is solely responsible for how it is used and for complying with the law
and with the acceptable-use rules of their network providers.

## Support

Driftband has no paid tier and no telemetry. If it saves you time, you can
[buy me a coffee](https://buymeacoffee.com/lukmorawski).

## License

[AGPL-3.0-or-later](LICENSE). If you run a modified version as a network
service, the license asks you to offer its source to your users; the
application's footer links to the source, so point it at your fork.
Bundled third-party components are listed in
[THIRD-PARTY-LICENSES.md](THIRD-PARTY-LICENSES.md).

# XCP Pulse

[![CI](https://github.com/acebmxer/xcp_pulse/actions/workflows/ci.yml/badge.svg)](https://github.com/acebmxer/xcp_pulse/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Version](https://img.shields.io/github/v/tag/acebmxer/xcp_pulse?label=version&sort=semver&filter=!*beta*&color=brightgreen)](CHANGELOG.md)
[![Last commit](https://img.shields.io/github/last-commit/acebmxer/xcp_pulse)](https://github.com/acebmxer/xcp_pulse/commits)
[![Issues](https://img.shields.io/github/issues/acebmxer/xcp_pulse)](https://github.com/acebmxer/xcp_pulse/issues)
[![Stars](https://img.shields.io/github/stars/acebmxer/xcp_pulse)](https://github.com/acebmxer/xcp_pulse/stargazers)
[![Forks](https://img.shields.io/github/forks/acebmxer/xcp_pulse)](https://github.com/acebmxer/xcp_pulse/forks)
[![Unique cloners](https://img.shields.io/badge/unique%20cloners-177-brightgreen)](https://github.com/acebmxer/xcp_pulse/graphs/traffic)
[![Python](https://img.shields.io/badge/python-3.12%2B-3776AB?logo=python&logoColor=white)](pyproject.toml)
[![Docker](https://img.shields.io/badge/docker-compose-2496ED?logo=docker&logoColor=white)](docker-compose.yml.example)
[![Platform: Linux](https://img.shields.io/badge/platform-linux-333333?logo=linux&logoColor=white)](#requirements)
[![Tests](https://img.shields.io/badge/tests-853%20unit-informational)](https://github.com/acebmxer/xcp_pulse/actions/workflows/ci.yml)
[![Ruff](https://img.shields.io/badge/ruff-clean-brightgreen)](https://github.com/acebmxer/xcp_pulse/actions/workflows/ci.yml)
[![Trivy](https://img.shields.io/badge/trivy-scanned-brightgreen)](https://github.com/acebmxer/xcp_pulse/actions/workflows/ci.yml)

Collects XCP-ng and Xen Orchestra logs, bundles them for download, analyses
them, and reports findings — for your own troubleshooting or to attach to a
Vates support ticket.

## Read next

| Page | What it covers |
| --- | --- |
| [Installation](docs/installation.md) | Getting the container running |
| [Configuration](docs/configuration.md) | Every setting, its default and what it does |
| [Architecture](docs/architecture.md) | How the pieces fit together |
| [Function index](docs/functions.md) | Every function in the codebase, in one place |
| [Contributing](CONTRIBUTING.md) | Development setup and conventions |
| [Security](SECURITY.md) | Threat model and reporting a vulnerability |

## Quick start

No clone and no build — the image is published to GHCR, so the compose file and
a config file are the whole deployment:

```bash
mkdir xcp-pulse && cd xcp-pulse
curl -o docker-compose.yml https://raw.githubusercontent.com/acebmxer/xcp_pulse/main/docker-compose.yml.example
curl -o xcp-pulse.env https://raw.githubusercontent.com/acebmxer/xcp_pulse/main/xcp-pulse.env.example

# Generate a password hash and paste it into xcp-pulse.env
docker compose run --rm xcp-pulse python -m app.hashpw

# Only if you're turning on self-update (off by default) — also edit
# docker-compose.yml per its own comments. See
# docs/configuration.md#xcp_pulse_enable_self_update.
curl -o .env https://raw.githubusercontent.com/acebmxer/xcp_pulse/main/.env.example
echo "DOCKER_GID=$(getent group docker | cut -d: -f3)" > .env

docker compose up -d
```

Then open `http://<server>:8080` and sign in. To build from source instead, or
to upgrade an existing install, see [Installation](docs/installation.md) —
including its [Troubleshooting](docs/installation.md#troubleshooting) section.

> [!IMPORTANT]
> XCP Pulse refuses to start until `XCP_PULSE_ADMIN_PASSWORD_HASH` is set. It
> never falls back to a default password.

## Requirements

- Docker with Compose v2
- A Xen Orchestra instance reachable over HTTP(S), and an API token for it
- Disk for collected bundles — roughly **450 MB per host per collection**

> [!IMPORTANT]
> **If Xen Orchestra sits behind a reverse proxy**, a log collection can come
> back truncated. This is a known, unsolved bug — intermittent, and not fixed
> by any config change tried so far. See [Xen Orchestra behind a reverse
> proxy](docs/installation.md#xen-orchestra-behind-a-reverse-proxy-known-bug-unsolved)
> for what is known and what to do about it today.

## What it does

Measured against a real XCP-ng 8.3 pool, so the numbers below are observed
rather than estimated:

- **Collect a host's full log bundle** via Xen Orchestra's REST API — the same
  status report `xen-bugtool` produces, which is what Vates ask for. A real
  bundle is **433 MB** — 603 files, all of `/var/log` — and downloads in about
  100 seconds. With its redacted copy a collection stores about **870 MB** and
  takes roughly **two minutes**. The XAPI audit trail can be added per
  collection with a checkbox; it is off by default because the bundle already
  contains `/var/log/audit.log` and its rotated copies, and the separate trail
  measured 770 MiB. Collection runs as a cancellable background job with
  progress and an ETA.
- **Redact** internal addresses, session tokens and credentials before anything
  leaves the machine. A single real `xensource.log` contained 8,359 lines
  matching password, secret or session patterns. The raw bundle is kept too, and
  the download list marks which copy is which. Redaction runs immediately by
  default, or can be switched off per collection to store the raw bundle only
  and redact it later, in seconds, once the rules you want are settled.
- **Report what was masked** — per-rule hit counts for the whole run, with a
  switched-off rule reading as *off* rather than as zero hits.
- **Keep the disk in check** — a retention policy that shows exactly which
  collections it would delete before you press the button.
- **Report findings from the API** — failed tasks, alarms, XAPI messages,
  missing patches, backup and restore results and the pool dashboard, each with
  the evidence behind it and what to do about it. Nothing is downloaded, so it
  answers in seconds rather than two minutes.
- **Report findings from collected logs** — select a stored `*-logs.tgz` bundle
  and analyze it locally for storage failures, multipath path failures, XAPI
  exceptions, HA fencing or heartbeat failures, out-of-memory events, clock
  sync failures and NFS server timeouts. The run downloads nothing, groups
  repeated matches by condition, redacts evidence, and stores JSON and
  Markdown reports beside the job. A finding seen in both the API report and
  a log report — matched by condition and, when timed, within an hour of
  each other — is marked as confirmed by the other, so one incident doesn't
  read as two.
- **Report NIC statistics** — a third card on the Findings page reads each
  physical NIC's link state (up/down, carrier, speed) from Xen Orchestra's own
  PIF data, and connects to ticked hosts over SSH for `ethtool -S` driver
  error/drop counters — the one thing this application reaches outside the
  Xen Orchestra API, because XO has no route for those. The report lists
  every physical interface read, not just the ones with a problem, so a
  clean run still shows what was checked; a host's virtual interfaces are
  told apart from real hardware using Xen Orchestra's own PIF list and left
  out. Each host has its own SSH key, saved
  separately — never one key shared across hosts — reused by any future check
  on that host rather than one key per function. XCP-ng has no lesser dom0
  account than root to create, so the key connects as root, and the actual
  privilege limit is a forced-command dispatcher script on `authorized_keys`
  allowlisting a fixed set of read-only checks by name — see
  [Configuration](docs/configuration.md) for the exact setup. A nonzero
  counter is flagged with what to check next (cable,
  transceiver, switch port), and correlates with a matching finding from the
  API or the logs the same way those two already correlate with each other.
  The same report also lists the pool's own network table — VLAN, MTU, and
  whether "NBD Connection" is enabled on each network, the same setting Xen
  Orchestra's own Network tab shows — and names which network each read
  interface belongs to and its NBD status, so a backup job that silently fell
  back from delta to full while naming NBD can be checked against the actual
  cause without leaving XCP Pulse.
- **Collect XO diagnostics** — a second, independent card on the Collect page
  for the raw detail Findings' classification leaves out: the full
  per-VM/per-disk task tree behind every backup and restore run in the
  window, plus that window's XAPI tasks, messages and alarms. Nothing is
  downloaded from a host, and none of it is host- or pool-scoped — pick which
  sources to read, each stored as its own raw and redacted JSON artifact.
- **Extract individual log categories** — ten families (XAPI, storage, audit,
  security, kernel, system, high availability, xenstore, RRD plugins, network)
  pulled from an already-collected bundle, current logs only unless rotated
  history is asked for too. Xen Orchestra's `logs.tgz` has no category filter
  of its own, so this extracts locally rather than downloading again — either
  right after a fresh collection or from any bundle already stored. Several
  categories at once come back as one combined archive.
- **Build a Vates support package** — one archive with the redacted log
  bundle, findings in Markdown and JSON, the redaction report, the inventory,
  and a manifest listing what's inside and what was masked, instead of
  gathering those downloads by hand. A NIC statistics report is included too,
  when one has already been run for this host. Package an already-stored
  collection, or collect one or more hosts and package them in one action —
  ticking more than one host offers a choice of one package per host or one
  combined package covering all of them, since a support ticket is usually
  about a pool-wide incident rather than a single host. Building one always
  runs a fresh findings check and inventory refresh alongside it, so it never
  ships with a gap.
- **Narrow any of the above to a date range** — presets for the last 24 hours,
  7 days, 30 days, since the last reboot, or a custom start/end. Xen
  Orchestra's `logs.tgz` still has no date filter of its own, so the first
  download of a bundle is unchanged; a range only shrinks what gets kept
  afterwards — a rotated log file outside the window is skipped by its
  modification time, and a file straddling the window edge has its lines
  filtered by a best-effort timestamp parse. Available when extracting log
  categories, reading findings from the API or from collected logs, and
  building a support package.
- **Learn to use it without leaving it** — a User manual at `/help` covers
  setup after the container is running and what each page does, alongside
  Installation, Configuration and Architecture, searchable, with GitHub's
  `[!NOTE]`/`[!WARNING]` callouts styled instead of shown as plain
  blockquotes. Docs ship inside the image, so what renders matches the
  version you are running.
- **Serve HTTPS with no reverse proxy of your own** — `XCP_PULSE_ENABLE_HTTPS`
  bundles a small nginx into the image that terminates TLS in front of the
  app: a self-signed certificate on first run, a plain-HTTP listener that
  redirects to it, and an upload form in Settings for your own certificate
  that nginx starts using immediately, no restart needed. Off by default;
  already running nginx-proxy-manager, Caddy or Traefik for other services
  works exactly as before.

## Configuration

The full list is in [docs/configuration.md](docs/configuration.md). The settings
you are most likely to change:

| Setting | Default | What it does |
| --- | --- | --- |
| `XCP_PULSE_ADMIN_USER` | `admin` | Username for the first admin account, created on first start |
| `XCP_PULSE_ADMIN_PASSWORD_HASH` | *(none)* | Argon2id hash for that first account; required |
| `XCP_PULSE_ENABLE_HTTPS` | `false` | Serve HTTPS with a built-in nginx, no reverse proxy needed |
| `XCP_PULSE_HTTPS` | `false` | Set true when served over HTTPS by your *own* reverse proxy |
| `XCP_PULSE_SESSION_HOURS` | `12` | Session lifetime |

## Security

XCP Pulse holds credentials that can read every log on your pool, and stores
files containing session tokens and internal network topology. Run it on a
trusted management network over HTTPS — either its own built-in nginx
(`XCP_PULSE_ENABLE_HTTPS=true`) or your own reverse proxy — not exposed to
the internet. See [SECURITY.md](SECURITY.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and the
[Code of Conduct](CODE_OF_CONDUCT.md). Pull requests target `dev`. Bugs and
ideas go in the [issues](https://github.com/acebmxer/xcp_pulse/issues); to
report a security problem, see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE).

XCP-ng and Xen Orchestra are projects of [Vates](https://vates.tech/). Xen
Orchestra is licensed under [AGPL-3.0](https://github.com/vatesfr/xen-orchestra).
XCP Pulse is an independent tool and is not affiliated with or endorsed by Vates.

## Credits

Built by [acebmxer](https://github.com/acebmxer). Sibling project:
[install_xen_orchestra](https://github.com/acebmxer/install_xen_orchestra).

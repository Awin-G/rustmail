<p align="center">
  <a href="README.md">中文</a> | <b>English</b>
</p>

<p align="center">
  <img src="docs/assets/logo.svg" alt="rustmail" width="112" height="112">
</p>

<h1 align="center">rustmail</h1>

<p align="center">
  <b>A single-process, memory-bounded mail server written in Rust</b><br>
  SMTP / IMAP / POP3 with a built-in web admin panel — made for small self-hosted mail domains.
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue.svg"></a>
  <img alt="Rust 1.100+" src="https://img.shields.io/badge/rust-1.100%2B-orange.svg">
  <img alt="Tests" src="https://img.shields.io/badge/tests-2%2C030%20passing-brightgreen.svg">
  <img alt="Platform" src="https://img.shields.io/badge/platform-linux%20x86__64%20%7C%20aarch64-lightgrey.svg">
</p>

---

**One process serves SMTP (inbound, submission and outbound delivery), IMAP4rev1, POP3, mail
authentication, rule-based filters, Prometheus metrics and a REST admin API** — with the web UI
compiled directly into the binary. No Node.js at deploy time, no external database, and no reverse
proxy in the mail path.

It is built for self-hosted domains with **1–10 mailboxes**: a 1 vCPU / 1 GB VPS is enough, and
idle memory sits around **27 MiB**.

> **Project status**: 0.2.0 (2026-12). This is a 0.x project maintained by one person. It is not a
> drop-in replacement for Postfix + Dovecot, and it does not include webmail, calendar, Sieve,
> JMAP or third-party spam filtering. Read the [comparison page](docs/getting-started/comparison.md)
> and the [security audit status](docs/operations/security-audit.md) before deploying.

## Why rustmail

| Concern | What rustmail does |
|---|---|
| **Predictable memory** | Measured idle RSS: **27.1 MiB**; about **28 KiB** per idle connection, 2000 idle connections ≈ **82.2 MiB**. Memory grows roughly linearly with connections and rises briefly under active requests; large messages are streamed, never loaded whole. Each connection has its own memory budget and is dropped rather than allowed to sink the process. |
| **Protocol coverage** | IMAP4rev1 + 14 implemented extensions (CONDSTORE / QRESYNC / SORT / THREAD / QUOTA / IDLE …), the full ESMTP extension set, and POP3 — covered by byte-level protocol tests. |
| **Crash safety** | Messages are acknowledged only after they reach disk. After `kill -9`, power loss or OOM, mailboxes and the queue stay consistent and the index self-heals; acked messages = messages on disk = messages readable after restart. |
| **Correct outbound delivery** | Persistent retry queue, DSN bounces (null sender, double-bounce suppression, loop detection), delayed warnings, and MX/TLS verification. |
| **Trustworthy authentication** | Inbound SPF/DKIM/DMARC checks with `Authentication-Results`; outbound DKIM signing; MTA-STS publishing and enforcement. |
| **Simple deployment** | Runs as a non-root user with only `CAP_NET_BIND_SERVICE`; a hardened systemd unit; release binaries target glibc 2.31 for broad compatibility. |
| **Observability** | Structured JSON logs, Prometheus metrics and an audit log with client IPs. |

The built-in web UI serves two audiences: **administrators** (users, domains, aliases, queue, audit
log, stats, global filter rules) and **mailbox owners** (password, quota, client settings, DNS
guidance, filters, spam templates).

### How memory scales

At idle, RSS is about 27 MiB. Each additional idle IMAP connection costs roughly **+28 KiB**
(2000 connections ≈ 82.2 MiB, nearly linear). Active requests push RSS up briefly — concurrent
Argon2 authentication (about 19 MiB working set per verification) and concurrent FETCH are the
main contributors — and it drops back when they finish. Large messages are streamed, so
**memory does not scale with message size**. For measurements, a capacity-planning formula and
collection commands, see [Memory budget](docs/architecture/memory-budget.md).

![Memory use as idle connections and active load change](docs/assets/memory-load.png)

## Architecture

```mermaid
flowchart LR
    subgraph NET["Internet"]
        MTA["Other MTAs"]
        MAIL["Mail clients"]
        WEB["Browser"]
    end
    subgraph HOST["Single host"]
        RM["rustmail<br/>single process · non-root<br/>SMTP · IMAP · POP3 · outbound queue · admin API"]
        STORE[("Maildir layout<br/>+ SQLite index")]
        SPOOL[("Outbound queue<br/>spool")]
        NGINX["nginx<br/>80 / 443"]
    end
    MTA -->|25 inbound| RM
    MAIL -->|587 · 465 · 993 · 995| RM
    WEB -->|443| NGINX
    NGINX -->|reverse proxy 127.0.0.1:8443| RM
    RM --- STORE
    RM --- SPOOL
```

> TLS for every mail port terminates inside the process ([ADR-0001](docs/architecture/adr/0001-tls-termination-in-process.md)).
> nginx only handles web traffic on 80/443, certificate issuance and static MTA-STS policy files.

| Crate | Responsibility |
|---|---|
| `rustmail` | Binary entry point: config loading, TLS, listeners, signals and graceful shutdown, CLI |
| `rustmail-core` | Config model, error types, address/domain normalization, logging, metrics |
| `rustmail-smtp` | SMTP state machine, ESMTP extensions, DKIM/SPF/DMARC integration, outbound queue, bounces |
| `rustmail-imap` | Zero-copy arena IMAP parser, command execution, IDLE notifications, cross-session sync |
| `rustmail-pop3` | POP3 state machine and IMAP interop locking |
| `rustmail-store` | Maildir I/O, SQLite index, UID/UIDVALIDITY, quotas, filter execution |
| `rustmail-mailauth` | SPF / DKIM / DMARC / MTA-STS policy (RFC 7208 / 6376 / 7489 / 8461) |
| `rustmail-filters` | Rule engine: 7 fields × 6 operators × 8 actions |
| `rustmail-auth` | Account store, Argon2 passwords, password history, login names, sessions and lockout |
| `rustmail-admin` | Admin-side storage: users, routing, queue, audit, stats, filters |
| `rustmail-web` | axum admin API + embedded frontend assets |

Dependency direction is one-way: `smtp / imap / pop3 / web → store → core`; protocol crates do not
depend on each other.

## Quick start

```bash
# 0) One-command install (Ubuntu/Debian, recommended): curl -fsSL ... | sudo bash
curl -fsSL https://raw.githubusercontent.com/awin-g/rustmail/main/deploy/install.sh | sudo bash

# 0b) Or run it with Docker — see "Docker (optional)" below

# 1) Build from source (Node.js is not required; without it the UI shows a placeholder page)
cargo build --release -p rustmail

# 2) Validate the config without starting the service
./target/release/rustmail --check-config --config deploy/config.example.toml

# 3) Create the admin account (users / dirs / config / systemd unit: see docs/deployment/install.md)
sudo ./target/release/rustmail user add admin --admin --config /etc/rustmail/config.toml

# 4) Start the service and check the five mail ports
sudo systemctl enable --now rustmail && ss -ltnp | grep rustmail
```

The panel listens on `127.0.0.1:8443` only and is reverse-proxied by nginx at
`https://<your-domain>/`. For the full walkthrough (certificates, DNS, firewall, fail2ban), start at
the [deployment overview](docs/deployment/index.md).

### Docker (optional, official image)

```bash
cp docker/env.example .env              # set RUSTMAIL_DOMAIN=example.com
docker compose run --rm rustmail init   # prints the admin password once + DNS checklist
docker compose up -d --wait
```

Official image: `ghcr.io/awin-g/rustmail` (`linux/amd64`, `linux/arm64`; version tags and `latest`).
The compose stack publishes mail ports 25/465/587/993/995 and the panel on 443 (bundled nginx sidecar
reverse-proxying loopback 8443; the admin API is never exposed directly). Config, TLS, DKIM, data, queue
and Maildir live in named volumes. The default self-signed certificate is for testing only; set
`RUSTMAIL_TLS=existing` and put trusted certificates in `docker/certs/`. Full guide:
[`docs/deployment/docker.md`](docs/deployment/docker.md).

### Screenshots

| Admin overview | My mailbox (self-service) |
|---|---|
| ![Admin overview](docs/assets/screenshots/panel-admin-dashboard.png) | ![My mailbox](docs/assets/screenshots/panel-user-mailbox.png) |

Screenshots come from a demo instance with demo data; the installed version is authoritative.

## Documentation

Most documentation is currently written in **Chinese**; this README is the English entry point, and
an English docs site and UI are planned for 0.3.0 (see [ROADMAP.md](ROADMAP.md)). The table below
maps out the docs tree.

| Directory | What you will find |
|---|---|
| [`docs/getting-started/`](docs/getting-started/index.md) | Concepts, a 10-minute local trial, client setup, [comparison with other mail servers](docs/getting-started/comparison.md) |
| [`docs/deployment/`](docs/deployment/index.md) | Requirements, build, install, **field-by-field configuration**, TLS, nginx, DNS, firewall, [Docker](docs/deployment/docker.md), [backup & restore](docs/deployment/backup-restore.md) (script + systemd timer), upgrade/rollback, troubleshooting |
| [`docs/operations/`](docs/operations/index.md) | [Monitoring & alerting](docs/operations/observability.md) (alert rules and dashboard in [deploy/monitoring/](deploy/monitoring/README.md)), benchmarks, [security audit](docs/operations/security-audit.md), acceptance criteria |
| [`docs/api/`](docs/api/index.md) | Admin API: auth & CSRF, error codes, every endpoint, data models, client connection parameters |
| [`docs/architecture/`](docs/architecture/index.md) | Process model, storage, queue, memory budget, security design, MTA-STS, ADRs |
| [`docs/protocols/`](docs/protocols/index.md) | SMTP / IMAP / POP3 MUST checklists, acceptance points and RFC mapping |
| [SECURITY.md](SECURITY.md) | How to report vulnerabilities privately, supported versions, response targets |
| [ROADMAP.md](ROADMAP.md) | 0.2.0 / 0.3.0 / 0.4.0 / 1.0 direction and what we explicitly do not plan |
| [CHANGELOG.md](CHANGELOG.md) | User-visible changes per release |

The docs site (MkDocs Material) can be previewed locally with `make docs-install && make docs-serve`.

## Build & test

```bash
cargo fmt --all --check                                # formatting
cargo clippy --workspace --all-targets -- -D warnings  # lints (zero-warning gate)
cargo test --workspace                                 # 2,030 tests (including doctests)
cargo doc --workspace --no-deps                        # API docs (rustdoc warnings are errors)
```

Or run the full pre-merge gate in one command: `make check`.

The admin panel is a separate Svelte + Vite project; `crates/rustmail-web/build.rs` copies the
built assets into the binary at compile time with `include_dir!`, so **Rust builds do not need
Node.js**:

```bash
cd web && npm ci && npm run build   # outputs web/dist; the next cargo build embeds it
cd web && npm test                  # frontend unit tests (node:test)
cd web && npm run size              # bundle budget (gzip < 300 KiB)
```

- **Toolchain**: `edition 2024`, `rust-version = 1.100`.
- **Production build**: `./deploy/build-for-prod.sh` compiles with `zig cc` targeting
  `x86_64-linux-gnu.2.31`; the artifact lands in `target/prod-glibc231/release/rustmail`. With
  `--arch aarch64` it cross-compiles the arm64 artifact to `target/prod-glibc231-aarch64/release/rustmail`;
  the script checks the GLIBC symbol ceiling.
- **Benchmarks and crash injection**: `benches/run_all.sh`, `benches/crash_test.sh`,
  `benches/idle-rss.sh`.

## Design red lines

These are enforced in code and CI, not marketing copy:

| # | Constraint |
|---|---|
| C1 | Memory: about 27 MiB idle, about 28 KiB per idle connection, brief peaks under active load; `[memory]` soft/hard limits protect the process (see [Memory budget](docs/architecture/memory-budget.md)) |
| C2 | Multiple domains work simultaneously (receiving, sending, authentication, DKIM, web) |
| C3 | TLS for mail ports terminates in-process; nginx never proxies mail traffic |
| C4 | The service runs non-root and listens only on configured ports; the admin API is loopback-only |
| C5 | Single host, 1–10 users; no third-party anti-spam/antivirus dependency |
| C6 | Mailboxes and queue survive crashes, power loss and OOM (`kill -9` injection tests) |

## Roadmap and how we compare

- [ROADMAP.md](ROADMAP.md): 0.2.0 security & trust work (per-IP limits, RCPT privacy, disk caps,
  same-domain `From` checks, Docker, backups, alerting, aarch64), 0.3.0 (English docs/UI, API
  consistency, vacation, DKIM rotation, 2FA/API tokens, autoconfig), 0.4.0 (TLS-RPT, DMARC RUA,
  Sieve, multiple admins), 1.0 (stable contracts) — plus what we explicitly do **not** plan
  (JMAP, DANE, third-party anti-spam, webmail/groupware, clustering).
- [Comparison](docs/getting-started/comparison.md): rustmail vs Postfix + Dovecot, Mailcow,
  Docker Mailserver and Maddy — each project's strengths, rustmail's trade-offs and when **not** to
  choose rustmail.

## Contributing & security

- Contribution workflow, commit conventions and test gates: [CONTRIBUTING.md](CONTRIBUTING.md).
  Code of conduct: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Support scope:
  [SUPPORT.md](SUPPORT.md).
- **Do not report vulnerabilities in public issues.** Use GitHub Security Advisories (private
  vulnerability reporting, enabled on this repository) as described in [SECURITY.md](SECURITY.md);
  the current status of known findings is tracked in the
  [security audit report](docs/operations/security-audit.md).
- Release process (versioning, tags, artifact verification): [RELEASING.md](RELEASING.md).

## License

[MIT](LICENSE) © 2026 rustmail contributors

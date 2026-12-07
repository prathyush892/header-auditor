# header-auditor

A self-hostable web security scanner. It grades a site's **HTTP security
headers, TLS, DNS (CAA, SPF, DMARC), cookies and well-known files**, explains
every finding with a copy-paste fix, and keeps watching: scheduled scans, grade
history, "what got worse" diffs, and alerts when a grade drops or a
certificate is about to expire.

It started as a zero-dependency Python CLI and grew into a TypeScript platform
(Next.js dashboard, Fastify API, BullMQ worker, PostgreSQL) around a scan
engine that both languages implement and test against shared cases.

![Sign up, add a site, scan it, read the report](docs/images/scan-flow.gif)

> **Use responsibly.** Only scan sites you own or are authorized to test. A scan
> is a handful of ordinary GET requests plus DNS lookups and a TLS handshake;
> nothing is probed or exploited. Scheduled scans and public reports require
> proving you control the domain (a DNS TXT record).

## Contents

- [Screenshots](#screenshots)
- [Features](#features)
- [Architecture](#architecture)
- [Quick start](#quick-start)
- [Python CLI](#python-cli)
- [Threat model](#threat-model)
- [Design decisions](#design-decisions)
- [Project layout](#project-layout)
- [Development](#development)
- [Deploy](#deploy)

## Screenshots

Every screenshot is a real scan: a local mock site on 127.0.0.1 changes its
headers between scans, the real engine grades it, and the dashboard shows what
the API stored. They are regenerated with one command
([`apps/e2e/screenshots/`](apps/e2e/screenshots/readme.spec.ts)).

**Grade history.** One site over four deploys: launched with framework
defaults (F), added the easy headers (D), shipped a strict CSP (A), then a
later deploy loosened it again (B).

![Site page with the scan list and a grade history chart going from F to A and down to B](docs/images/site-history.png)

**What got worse.** The diff between the last two scans names the two checks
that regressed, the before/after evidence and the fix.

![Compare page: Content-Security-Policy and Cross-Origin-Opener-Policy went from pass to warning](docs/images/scan-compare.png)

**The report.** Findings grouped by severity, each with a fix, plus one
snippet that fixes every header issue at once for nginx, Express (helmet) or
Next.js.

![Scan report with grade D, severity counts and a generated nginx config snippet](docs/images/scan-report.png)

## Features

| Area           | What it does                                                                                                       |
| -------------- | ------------------------------------------------------------------------------------------------------------------ |
| Header checks  | HSTS, CSP (parsed, not pattern-matched), clickjacking, nosniff, Referrer-Policy, Permissions-Policy, COOP, cookies |
| Beyond headers | TLS version, certificate expiry/issuer/hostname, weak ciphers; HTTP→HTTPS redirect; mixed content; SRI             |
| DNS and files  | CAA, SPF and DMARC strength; `security.txt` (RFC 9116); sensitive paths exposed by `robots.txt`                    |
| Dashboard      | Sites, reports with fix snippets, grade history chart, scan-to-scan diff                                           |
| Monitoring     | Daily/weekly scheduled scans, email and signed-webhook alerts on grade drops and expiring certificates             |
| Sharing        | Opt-in public report link (256-bit unguessable ID) and an embeddable SVG grade badge                               |
| Accounts       | Email + password (argon2id), httpOnly session cookies, CSRF tokens, rate-limited login, owner-scoped data          |
| CLI            | The original Python CLI: no dependencies, `--json`, `--min-grade` as a CI gate                                     |

## Architecture

```mermaid
flowchart LR
  browser([Browser])

  subgraph public["Public"]
    web["apps/web<br/>Next.js dashboard<br/>(proxies /api)"]
  end

  subgraph private["Private network"]
    api["apps/api<br/>Fastify REST API<br/>auth · sites · scans · sharing"]
    scheduler["scheduler<br/>(api image)<br/>enqueues due scans"]
    worker["apps/worker<br/>BullMQ consumer<br/>runs scans · sends alerts"]
    pg[(PostgreSQL<br/>packages/db · Prisma)]
    redis[(Redis<br/>packages/queue · BullMQ)]
  end

  targets([Scanned sites<br/>alert webhooks])
  core["packages/core<br/>scan engine + SSRF guard"]

  browser -- HTTPS --> web
  web -- "/api/*" --> api
  api --> pg
  api -- enqueue --> redis
  scheduler --> pg
  scheduler -- enqueue --> redis
  redis -- jobs --> worker
  worker --> pg
  worker -. uses .-> core
  worker -- "GET, DNS, TLS (guarded)" --> targets
```

A scan, end to end: the dashboard calls `POST /api/sites/:id/scans`; the API
checks ownership, inserts a `QUEUED` row and enqueues its ID; a worker claims
the row (`QUEUED → RUNNING` in one conditional update, so two workers can't
run the same scan; a stale `RUNNING` row can be re-claimed after a crash), runs the engine, stores the report and findings, and evaluates
the site's alert rules. The report page polls until the row is `SUCCEEDED` or
`FAILED`.

Only the dashboard is reachable from the internet. The API, scheduler and
worker sit on a private network, and only the worker talks to the outside
world, through the engine's SSRF guard.

## Quick start

The whole stack from the production images (Docker):

```bash
cp .env.example .env
sed -i "s/change-me-local-only/$(openssl rand -hex 24)/g" .env
docker compose --profile app up -d --build
deploy/smoke-test.sh          # then open http://localhost:3000
```

Without Docker, the dashboard with an in-memory API (data is lost on restart):

```bash
corepack enable && pnpm install && pnpm build
pnpm --filter @header-auditor/web dev:api   # API on 127.0.0.1:3001
pnpm --filter @header-auditor/web dev       # open http://localhost:3000
```

## Python CLI

The original CLI in [`cli-python/`](cli-python/) still works on its own and
has no runtime dependencies (Python 3.9+).

```
$ header-auditor https://example.com
URL:    https://example.com/
Status: 200
Score:  42/100  Grade: D

[FAIL] Strict-Transport-Security: Header missing.
        -> Add `Strict-Transport-Security: max-age=31536000; includeSubDomains`.
[WARN] Content-Security-Policy: script-src allows 'unsafe-inline'.
...
```

```bash
cd cli-python && pip install .
header-auditor https://your-site.example                 # coloured table
header-auditor https://your-site.example --json          # machine-readable
header-auditor https://your-site.example --min-grade B   # exit 1 if below B (CI gate)
header-auditor http://localhost:3000 --no-redirects      # audit the first response only
```

Exit codes: `0` ok, `1` grade below `--min-grade`, `2` network/usage error.
As a CI step:

```yaml
- run: pip install "git+https://github.com/prathyush892/header-auditor.git#subdirectory=cli-python"
- run: header-auditor https://staging.your-site.example --min-grade B
```

### Scoring

| Check                      | Weight | Passes when                                                                                   |
| -------------------------- | ------ | --------------------------------------------------------------------------------------------- |
| Strict-Transport-Security  | 20     | `max-age` ≥ 1 year with `includeSubDomains` (HTTPS only)                                      |
| Content-Security-Policy    | 25     | Enforced policy without `unsafe-inline`/`unsafe-eval`/`*` in scripts, `object-src` restricted |
| Clickjacking protection    | 15     | CSP `frame-ancestors` or `X-Frame-Options: DENY/SAMEORIGIN`                                   |
| X-Content-Type-Options     | 10     | `nosniff`                                                                                     |
| Referrer-Policy            | 10     | `no-referrer`, `same-origin`, `strict-origin(-when-cross-origin)`                             |
| Permissions-Policy         | 10     | Present                                                                                       |
| Cross-Origin-Opener-Policy | 5      | `same-origin` or `same-origin-allow-popups` (parameters such as `report-to` are ignored)      |
| Information disclosure     | 5      | No version numbers in `Server` / `X-Powered-By` / ASP.NET headers                             |
| Cookie flags               | 10     | Every `Set-Cookie` has `Secure` (HTTPS), `HttpOnly`, `SameSite`                               |

Score = earned / available × 100, rounded half to even (so 12.5 → 12 in both
engines). Grades: A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, else F. Checks that don't
apply (HSTS over plain HTTP, cookies when none are set) are left out of the
total. The TLS, DNS and content checks are reported as findings with a
severity; the grade is the header score, so it means the same thing in the CLI
and the dashboard.

## Threat model

A scanner is a service that makes requests **to addresses its users choose**.
That is the main thing to defend, followed by the usual web-app risks.

**Assets:** user accounts and sessions; which sites a user monitors and their
findings (a weakness list for someone else's site is useful to an attacker);
the internal network the worker runs in; alert webhook secrets; the
availability of the service.

**Trust boundaries:** browser → dashboard (public internet); dashboard → API
(private network); worker → the internet (attacker-chosen destinations);
alert receivers (attacker-chosen URLs).

| Threat                                                                                                                    | Mitigation                                                                                                                                                                                                                                                                                                                                              |
| ------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **SSRF**: a user adds `http://169.254.169.254/` or `http://localhost:6379/` as a "site", or a public site redirects there | Every outbound request (scans and webhooks) goes through one guard in `packages/core`: http(s) only, no credentials in URLs, private/loopback/link-local/metadata ranges refused, and the check runs on **every resolved address at connect time** so DNS rebinding can't swap one in. Redirects are re-checked hop by hop; webhooks don't follow them. |
| **Using the scanner against third parties** (scheduled scanning of sites you don't own, publishing their weaknesses)      | Scheduled scans and public reports require domain-ownership verification via a per-site DNS TXT token. Each account has a cap on scans in flight.                                                                                                                                                                                                       |
| **Account takeover** (credential stuffing, password dump)                                                                 | argon2id with a constant-time path for unknown emails, login rate limits per account and per IP, sessions stored as SHA-256 of a 256-bit token (a database dump can't be replayed).                                                                                                                                                                     |
| **CSRF / session theft**                                                                                                  | httpOnly + SameSite session cookie; state-changing requests need an `Origin` on the allow-list and a CSRF token (HMAC of the session token) in a header; strict CSP and the other headers this tool checks, enforced in CI (`self-audit` must grade A).                                                                                                 |
| **IDOR** (reading another user's site or scan)                                                                            | Every query is scoped by owner in the store layer; missing and not-yours both return 404. Authorization tests cover each route.                                                                                                                                                                                                                         |
| **Leaking reports through share links**                                                                                   | Opt-in per site, 256-bit IDs from the OS CSPRNG, revocable; public pages are rate-limited and carry `noindex`.                                                                                                                                                                                                                                          |
| **Hostile scan targets** (huge bodies, slow responses, malformed headers, TLS weirdness)                                  | Hard per-phase timeouts and body size caps; parsers written for untrusted input; findings store only bounded excerpts. The worker runs as an unprivileged user in a read-only container with no capabilities.                                                                                                                                           |
| **Forged or replayed alerts**                                                                                             | Webhooks are HTTPS-only and signed (`t=…,v1=HMAC-SHA256`), so receivers can reject forgeries and old timestamps. Emails only go to the account's own address.                                                                                                                                                                                           |
| **Host-header injection / spoofed client IPs**                                                                            | Redirects are built from configured `WEB_PUBLIC_ORIGIN`, never from `Host`; `X-Forwarded-For` is trusted only from configured proxy CIDRs.                                                                                                                                                                                                              |
| **Supply chain**                                                                                                          | Lockfile-pinned installs, CodeQL, `pnpm audit` + `pip-audit` + Trivy gated by `vuln-gate` with expiring, reasoned exceptions, Dependabot. See [SECURITY.md](SECURITY.md).                                                                                                                                                                               |

**Out of scope:** active vulnerability testing (no payloads, fuzzing or port
scans: this is a configuration auditor), a compromised host or database, and
volumetric DDoS (left to the platform's edge).

## Design decisions

- **One engine, two languages, shared test cases.** The Python CLI came first;
  the TypeScript engine is a port. Instead of trusting the port, both run the
  same cases in [`spec/parity/`](spec/parity/) and must agree on status, score
  and weight. That caught real differences, such as Python's banker's rounding
  versus `Math.round`, so the scoring rule now spells out "round half to even".
- **Pure checks, I/O at the edges.** A check is a function from headers (or a
  parsed TLS/DNS result) to a finding. Fetching, DNS and TLS are injected, so
  ~800 engine tests run without a network and integration tests use servers
  on 127.0.0.1 only.
- **The SSRF guard checks addresses, not URLs.** Validating the hostname
  string is not enough: `evil.example` can resolve to 127.0.0.1, or resolve
  to a public IP for the check and a private one for the connection. The
  guard hooks the socket's DNS lookup, so the address that is checked is the
  address that is connected to.
- **API and worker are separate processes joined by a queue.** Scans are slow
  and talk to untrusted servers; the API should stay fast and should never be
  the process that does that. BullMQ gives retries and backpressure; the
  database row, not the queue, is the source of truth for a scan's state, so
  a lost or duplicated job can't corrupt it.
- **Interfaces with in-memory and Prisma implementations.** Routes depend on
  `SiteStore`, `ScanQueue` and friends. Unit tests and the browser E2E test
  use in-memory versions; one composition root (`apps/api/src/production.ts`)
  picks Postgres and Redis. The same contract tests run against both store
  implementations.
- **Ownership verification before automation.** Anyone can type any URL into a
  scanner. Scanning it once is like visiting it; scanning it every day and
  publishing the result is not, so those features wait for a DNS TXT proof.
- **CSRF token derived from the session.** `HMAC(session token, "csrf:v1")`
  needs no extra secret or column, and a page on another origin can't read or
  compute it.
- **The product audits itself.** CI starts the dashboard and API, scans them
  with this engine and fails unless every page grades A. The headers the tool
  recommends are the headers it ships with.
- **Security tooling as policy, not noise.** Audit and image-scan results go
  through `vuln-gate`: anything above the threshold fails CI unless it has an
  exception with a reason and an expiry date at most 90 days out.
- **Production images are boring on purpose.** Multi-stage builds, non-root
  user, read-only root filesystem, all capabilities dropped, migrations as a
  separate release step, fail-fast startup checks. Details in
  [docs/deploy.md](docs/deploy.md).

Each roadmap step has a devlog entry with the reasoning behind it:
[docs/devlog/](docs/devlog/README.md).

## Project layout

```
cli-python/          original Python CLI: checks.py (pure), cli.py (fetch, render), tests
apps/
  web/               Next.js 15 dashboard; proxies /api/* to the API
  api/               Fastify REST API: auth, sites, scans, schedules, sharing, alerts config
  worker/            BullMQ consumer: runs scans with packages/core, stores results, sends alerts
  e2e/               Playwright browser test, its local stack, and the README screenshots
packages/
  core/              TypeScript scan engine: checks, scoring, fetcher, TLS, DNS, SSRF guard
  db/                Prisma schema + migrations for PostgreSQL
  queue/             scan-queue contract shared by the API (producer) and worker (consumer)
  self-audit/        scans the running dashboard/API in CI (must grade A); deploy-file policy tests
  vuln-gate/         CI policy over pnpm audit, pip-audit and Trivy reports (expiring exceptions)
spec/parity/         shared cases both engines must agree on
Dockerfile           production images: api (+ scheduler, migrations), worker, web
deploy/              Fly.io configs and a post-deploy smoke test
docs/                deploy guide, devlog, README images
```

## Development

Node 22+, pnpm 10, Python 3.9+.

```bash
corepack enable
pnpm install
pnpm check        # eslint (incl. security rules) + prettier + tsc + vitest
pnpm test:py      # the Python suite (or: cd cli-python && pytest -q)
```

Local Postgres and Redis, bound to 127.0.0.1:

```bash
cp .env.example .env          # set local passwords; .env is git-ignored
docker compose up -d --wait
pnpm --filter @header-auditor/db migrate:deploy
```

The db package's own tests don't need Docker: they apply the migrations to
PGlite (Postgres compiled to WASM) and connect to it over 127.0.0.1.

Browser end-to-end test (sign up, add a site, scan a mock target on
127.0.0.1, read the report); Playwright starts every server it needs:

```bash
pnpm build
pnpm --filter @header-auditor/e2e exec playwright install chromium   # once
pnpm e2e
```

Regenerate the README screenshots and GIF (needs `ffmpeg` for the GIF):

```bash
pnpm build
pnpm --filter @header-auditor/e2e screenshots   # writes docs/images/
```

Dependency audit with the same policy CI uses:

```bash
pnpm audit --json > pnpm-audit.json
pnpm --filter @header-auditor/vuln-gate build
pnpm vuln-gate --pnpm-audit pnpm-audit.json --exceptions security/vuln-exceptions.json
```

## Deploy

[docs/deploy.md](docs/deploy.md) covers the images, the configuration a
production deploy needs, and step-by-step Fly.io deployment: three apps
(public dashboard; private API + scheduler; worker), migrations as the release
step, and a smoke test to run afterwards.

## License

MIT, see [LICENSE](LICENSE).

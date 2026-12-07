# Deploying header-auditor

Three container images, built from the one `Dockerfile` at the repository
root, run five processes:

```
                    ┌──────────────────────────── private network ───────────────────────────┐
 browser ──HTTPS──► │ web (Next.js)  ──/api/*──►  api (Fastify)  ──►  Postgres                │
                    │   :3000                       :3001          ──►  Redis ◄── scheduler   │
                    │                                                     ▲                   │
                    │                                                     └──── worker ──────────► scanned sites
                    └────────────────────────────────────────────────────────────────────────┘
```

| Image target | Processes                                                         | Listens | Public |
| ------------ | ----------------------------------------------------------------- | ------- | ------ |
| `web`        | `node apps/web/server.js` (Next.js standalone)                    | 3000    | yes    |
| `api`        | `node dist/main.js` (API)                                         | 3001    | no     |
|              | `node dist/schedules/main.js` (scheduler)                         | –       | no     |
|              | `node node_modules/@header-auditor/db/dist/migrate.js` (one-shot) | –       | no     |
| `worker`     | `node dist/main.js` (BullMQ scan worker)                          | –       | no     |

Only the dashboard is exposed. The browser never talks to the API directly:
`/api/*` on the dashboard is proxied to it, so the session cookie is
first-party and the API needs no CORS.

All images run as the unprivileged `node` user, with application files owned
by root (read-only to the process). They contain no compiler, package manager
or dev dependencies. CI builds them on every push, lints the Dockerfile
(hadolint), starts the whole stack with Docker Compose and runs
`deploy/smoke-test.sh` against it; the Security workflow scans them with
Trivy.

## 1. Run the production stack locally

```bash
cp .env.example .env
# Replace both change-me-local-only passwords with URL-safe values, e.g.:
sed -i "s/change-me-local-only/$(openssl rand -hex 24)/g" .env   # macOS: sed -i ''
docker compose --profile app up -d --build
deploy/smoke-test.sh                 # waits for the stack, then checks it
open http://localhost:3000           # sign up, add a site, scan it
```

`--profile app` adds `migrate`, `api`, `scheduler`, `worker` and `web` to the
default `postgres` and `redis`. The dashboard is published on
`127.0.0.1:3000` only. Every application container is `read_only`, drops all
Linux capabilities and sets `no-new-privileges`.

Logs: `docker compose --profile app logs -f api worker`. Stop and delete the
data: `docker compose --profile app down -v`.

## 2. Configuration

Everything is environment variables, validated at startup: a process with a
bad value exits with a message naming the variable (never its value, since
the URLs contain passwords). `.env.example` documents every variable and its
default. What a production deploy must set:

| Variable              | api | scheduler | worker | web       | Notes                                                                     |
| --------------------- | --- | --------- | ------ | --------- | ------------------------------------------------------------------------- |
| `DATABASE_URL`        | ✓   | ✓         | ✓      |           | Secret. `postgresql://…`; add `?sslmode=require` off a private network    |
| `REDIS_URL`           | ✓   | ✓         | ✓      |           | Secret. `redis://` or `rediss://`; Redis must use `noeviction`            |
| `NODE_ENV=production` | ✓   | ✓         | ✓      | (set)     | Turns on the production-only refusals (insecure cookies, private targets) |
| `API_ALLOWED_ORIGINS` | ✓   |           |        |           | The dashboard's public origin (CSRF defence)                              |
| `API_TRUSTED_PROXIES` | ✓   |           |        |           | Subnet the dashboard connects from, so rate limits see real client IPs    |
| `WEB_PUBLIC_ORIGIN`   |     |           |        | ✓         | The dashboard's public origin (redirect target for signed-out visitors)   |
| `API_INTERNAL_URL`    |     |           |        | build arg | Where `/api/*` is proxied. Baked in at build time                         |
| `ALERT_SMTP_URL`      |     |           | opt.   |           | Secret. Email alerts; webhooks work without it                            |

Two of these exist because of how the request reaches the API:

- **`WEB_PUBLIC_ORIGIN`.** Inside the container, Next.js only knows its own
  address (`localhost:3000`). Building the `/login` redirect from the `Host`
  header would let a client pick the redirect target (host-header injection),
  so the public origin is configuration. It must be `https` unless it is
  `localhost`.
- **`API_TRUSTED_PROXIES`.** The API's TCP peer is always the dashboard, so
  without this every visitor would share one IP for rate limiting. Trusting
  `X-Forwarded-For` wholesale (`API_TRUST_PROXY=true`) would let anyone write
  a fake IP into it. Listing the proxies' subnet makes the API take the first
  address from the right that isn't a known proxy: on Fly.io, the one Fly's
  edge appended.

## 3. Deploy to Fly.io

Three Fly apps, one per image. The configs are in `deploy/fly/`. Rename the
apps to something unique and update the names inside the three files
(`API_ALLOWED_ORIGINS`, `WEB_PUBLIC_ORIGIN`, `API_INTERNAL_URL`).

```bash
fly auth login
fly apps create header-auditor-api
fly apps create header-auditor-worker
fly apps create header-auditor-web
```

**Postgres 17 and Redis 7.** Any provider works. On Fly: `fly mpg create`
(Managed Postgres) and `fly redis create` (Upstash Redis; turn eviction off). Both
give you a URL; set it on every app that needs it:

```bash
fly secrets set --app header-auditor-api    DATABASE_URL='postgresql://…' REDIS_URL='redis://…'
fly secrets set --app header-auditor-worker DATABASE_URL='postgresql://…' REDIS_URL='redis://…'
```

**Deploy**, from the repository root, API first (its release step runs the
migrations):

```bash
fly deploy . --config deploy/fly/api.toml    --dockerfile Dockerfile
fly deploy . --config deploy/fly/worker.toml --dockerfile Dockerfile
fly deploy . --config deploy/fly/web.toml    --dockerfile Dockerfile
deploy/smoke-test.sh https://header-auditor-web.fly.dev https://header-auditor-web.fly.dev
```

What happens on each API deploy:

1. Fly builds the `api` target.
2. `release_command` starts a temporary machine with the new image and runs
   `migrate.js` (`prisma migrate deploy`). The schema engine is already in
   the image, so nothing is downloaded at release time. If a migration
   fails, the release is aborted and the previous version keeps running.
3. The `app` and `scheduler` process groups are replaced one machine at a
   time. A machine only receives traffic once `/health/ready` (Postgres and
   Redis reachable) passes.

**Custom domain:** `fly certs add audit.example.com --app header-auditor-web`,
point DNS at the app, then change `WEB_PUBLIC_ORIGIN` (web.toml) and
`API_ALLOWED_ORIGINS` (api.toml) to `https://audit.example.com` and deploy both.

**Rollback:** `fly releases --app header-auditor-api`, then
`fly deploy --app header-auditor-api --image <previous image>`. Migrations
only go forward, so every migration has to be compatible with the code
before it (add a column, deploy, then use it; never rename in one step).

## 4. Other platforms (Railway, Render, Kubernetes, a VM)

Only the Fly.io path above has configuration in this repository. The images
are ordinary OCI images, so any platform that runs containers works; what a
deploy needs is the same everywhere:

- Build the `api`, `worker` and `web` targets (`docker build --target …`),
  passing `API_INTERNAL_URL` as a build argument for `web`.
- Run the migrate command once per release, before the new API starts, and
  stop the release if it fails.
- Run the API, scheduler and worker as separate services from those images,
  with the variables in section 2. Expose only the web service.
- If the private network is IPv6-only (as on Fly.io), set `API_HOST=::`.

## 5. Running a public demo

A public instance scans whatever URLs its users enter, so keep the defaults
that limit that:

- `WORKER_ALLOW_PRIVATE_TARGETS=false` and `SITES_ALLOW_PRIVATE_TARGETS=false`
  (both refused in production anyway): the SSRF guard blocks private,
  loopback and cloud-metadata addresses, after DNS resolution and on every
  redirect.
- Scans are a handful of ordinary GET requests, the same a browser makes.
  Scheduled (recurring) scans require proving domain ownership first.
- Per-user limits (`SITES_MAX_PER_USER`, `SCANS_MAX_ACTIVE_PER_USER`) and the
  login/public rate limits stay on. Consider lowering them for a demo.
- Seed the demo with a site you own (the project's own dashboard is a good
  one: CI already requires it to grade A).

## 6. Before going live

- [ ] `NODE_ENV=production` on every process; secrets only via `fly secrets`
      (never in `*.toml` or the image).
- [ ] `WEB_PUBLIC_ORIGIN` and `API_ALLOWED_ORIGINS` are the exact public
      origin, `https://`.
- [ ] Postgres has backups, and the connection uses TLS when it leaves the
      private network.
- [ ] Redis uses `maxmemory-policy noeviction` (BullMQ loses jobs otherwise).
- [ ] `deploy/smoke-test.sh` passes against the public URL.
- [ ] Scan the deployment with the project itself and check it grades A.

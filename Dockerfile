# syntax=docker/dockerfile:1.7
#
# Production images for header-auditor, one multi-stage file for the whole
# workspace. Build one target at a time:
#
#   docker build --target api    -t header-auditor-api .
#   docker build --target worker -t header-auditor-worker .
#   docker build --target web    -t header-auditor-web \
#     --build-arg API_INTERNAL_URL=http://api:3001 .
#
# The api image also runs the scheduler (node dist/schedules/main.js) and the
# database migrations (node node_modules/@header-auditor/db/dist/migrate.js).
# docker-compose.yml (profile "app") and deploy/fly/*.toml show all of them.
#
# Layout: `build` installs the full workspace once and compiles everything;
# each runtime target copies in only what its process needs (`pnpm deploy`
# output for the Node services, Next.js standalone output for the dashboard).
# Runtime images have no compiler, no pnpm, no dev dependencies, no source
# maps' sources, and run as the unprivileged `node` user with the application
# files owned by root, so a compromised process can't rewrite its own code.

# Debian (glibc), not Alpine: argon2 and Prisma ship prebuilt glibc binaries,
# and Prisma's schema engine needs OpenSSL 3, which bookworm provides.
# Node 22 matches .nvmrc. Dependabot (docker ecosystem) proposes updates.
ARG NODE_IMAGE=node:22-bookworm-slim

# ---------------------------------------------------------------------------
FROM ${NODE_IMAGE} AS build
# Must equal "packageManager" in package.json (a test checks this).
ARG PNPM_VERSION=10.28.0
ENV CI=true \
    NEXT_TELEMETRY_DISABLED=1 \
    CHECKPOINT_DISABLE=1 \
    npm_config_store_dir=/pnpm-store
# openssl: Prisma inspects it to pick the right schema-engine build.
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssl ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && npm install --global --ignore-scripts "pnpm@${PNPM_VERSION}"
WORKDIR /repo

# Dependencies first, keyed on the lockfile only, so editing source code
# doesn't invalidate the (slow) download layer.
COPY pnpm-lock.yaml pnpm-workspace.yaml ./
RUN --mount=type=cache,id=pnpm-store,target=/pnpm-store pnpm fetch

COPY . .
RUN --mount=type=cache,id=pnpm-store,target=/pnpm-store \
    pnpm install --frozen-lockfile --offline

# Where the dashboard forwards /api/*. Next.js bakes rewrites into the build,
# so this is a build argument, not a runtime variable. Origin only.
ARG API_INTERNAL_URL=http://api:3001
RUN NEXT_OUTPUT=standalone API_INTERNAL_URL="${API_INTERNAL_URL}" \
    pnpm --filter "@header-auditor/api..." \
         --filter "@header-auditor/worker..." \
         --filter "@header-auditor/web..." build

# Self-contained production trees: the package's dist, its production
# dependencies, and workspace packages copied in (not symlinked). Then fetch
# Prisma's schema engine into the api tree, so migrating a release never
# downloads a binary at deploy time (and works without outbound internet).
RUN --mount=type=cache,id=pnpm-store,target=/pnpm-store \
    pnpm --filter @header-auditor/api deploy --prod --legacy /out/api \
 && pnpm --filter @header-auditor/worker deploy --prod --legacy /out/worker \
 && node /out/api/node_modules/@header-auditor/db/dist/migrate.js --prepare

# ---------------------------------------------------------------------------
FROM ${NODE_IMAGE} AS runtime
ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1
# Debian security updates published since the base image was built: the
# first Trivy scan found fixed-but-not-yet-included CVEs (PAM, zlib, zstd).
# npm, corepack and yarn are not needed at runtime: removing them removes
# their dependency trees (and the CVEs that come with them) from the image.
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && rm -rf /var/lib/apt/lists/* \
 && rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack \
           /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack \
           /opt/yarn-* /usr/local/bin/yarn /usr/local/bin/yarnpkg
WORKDIR /app

# ---------------------------------------------------------------------------
FROM runtime AS api
# libssl for Prisma's schema engine (migrations run from this image).
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssl \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/api /app
# CHECKPOINT_DISABLE: the Prisma CLI (migrations) must not phone home.
ENV API_HOST=0.0.0.0 \
    API_PORT=3001 \
    CHECKPOINT_DISABLE=1
USER node
EXPOSE 3001
HEALTHCHECK --interval=15s --timeout=3s --start-period=20s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:'+(process.env.API_PORT||3001)+'/health').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"]
CMD ["node", "dist/main.js"]

# ---------------------------------------------------------------------------
FROM runtime AS worker
COPY --from=build /out/worker /app
USER node
CMD ["node", "dist/main.js"]

# ---------------------------------------------------------------------------
FROM runtime AS web
COPY --from=build /repo/apps/web/.next/standalone /app
COPY --from=build /repo/apps/web/.next/static /app/apps/web/.next/static
# The only writable path: Next.js may create its cache here at runtime.
RUN mkdir -p /app/apps/web/.next/cache && chown node:node /app/apps/web/.next/cache
# Listen on every interface inside the container (Docker sets HOSTNAME to the
# container id otherwise, and Next.js would bind to that).
ENV HOSTNAME=0.0.0.0 \
    PORT=3000
USER node
EXPOSE 3000
HEALTHCHECK --interval=15s --timeout=3s --start-period=20s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:'+(process.env.PORT||3000)+'/login').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"]
CMD ["node", "apps/web/server.js"]

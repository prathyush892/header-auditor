/**
 * Share-link routes over HTTP: the owner side (/sites/:id/share) and the
 * public side (/public/reports, /public/badges).
 *
 * The core flow and the authorization cases run on the memory stores and on
 * Postgres (PGlite on 127.0.0.1) through the Prisma stores. No test sends
 * traffic anywhere else: scans are written straight into the stores.
 */
import { createPrismaClient, type PrismaClient } from "@header-auditor/db";
import type { FastifyInstance, LightMyRequestResponse } from "fastify";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { MemoryRateLimiter } from "../src/auth/rate-limit.js";
import { createPrismaAuthStore } from "../src/auth/prisma-store.js";
import { MemoryAuthStore } from "../src/auth/store.js";
import type { Env } from "../src/config.js";
import { createPrismaScanStore } from "../src/scans/prisma-store.js";
import { MemoryScanQueue } from "../src/scans/queue.js";
import { MemoryScanStore } from "../src/scans/store.js";
import { BADGE_CONTENT_TYPE, type PublicReport, type PublicShare } from "../src/sharing/routes.js";
import { createPrismaShareStore } from "../src/sharing/prisma-store.js";
import { MemoryShareStore } from "../src/sharing/store.js";
import { generateShareId } from "../src/sharing/token.js";
import { createPrismaSiteStore } from "../src/sites/prisma-store.js";
import { MemorySiteStore } from "../src/sites/store.js";
import { createTestApp, type LogCapture } from "./helpers/app.js";
import { fastHasher, ORIGIN, register, type Session, sessionFrom } from "./helpers/auth.js";
import { startTestDatabase, type TestDatabase } from "./helpers/database.js";

let testDb: TestDatabase;
let prisma: PrismaClient;

beforeAll(async () => {
  testDb = await startTestDatabase();
  expect(new URL(testDb.url).hostname).toBe("127.0.0.1");
  prisma = createPrismaClient({ databaseUrl: testDb.url, maxConnections: 4 });
});

afterAll(async () => {
  await prisma.$disconnect();
  await testDb.stop();
});

const ENV: Env = { AUTH_COOKIE_SECURE: "false" };
const MISSING_ID = "00000000-0000-4000-8000-000000000000";
let userCounter = 0;
let siteCounter = 0;

interface Harness {
  readonly app: FastifyInstance;
  readonly logs: LogCapture;
  verify(siteId: string): Promise<void>;
  succeed(siteId: string, grade: "A" | "B" | "C" | "D" | "F", score: number): Promise<void>;
}

interface HarnessOptions {
  readonly env?: Env;
  readonly rateLimiter?: MemoryRateLimiter;
}

async function memoryHarness(options: HarnessOptions = {}): Promise<Harness> {
  const sites = new MemorySiteStore();
  const scans = new MemoryScanStore(sites);
  const { app, logs } = await createTestApp({
    env: { ...ENV, ...options.env },
    auth: { store: new MemoryAuthStore(), hasher: fastHasher(), pruneIntervalMs: 0 },
    sites: { store: sites },
    scans: { store: scans, queue: new MemoryScanQueue() },
    sharing: {
      store: new MemoryShareStore(sites, scans),
      ...(options.rateLimiter === undefined ? {} : { rateLimiter: options.rateLimiter }),
    },
  });
  return {
    app,
    logs,
    verify: (siteId) => {
      sites.markVerified(siteId, new Date());
      return Promise.resolve();
    },
    async succeed(siteId, grade, score) {
      const owner = sites.all().find((s) => s.id === siteId)?.ownerId ?? "";
      const created = await scans.createScan(owner, siteId, "MANUAL", {
        maxActivePerUser: 100,
        activeWindowMs: 60_000,
      });
      if (created.kind !== "created") throw new Error(created.kind);
      const at = new Date();
      scans.complete(created.scan.id, {
        status: "SUCCEEDED",
        grade,
        score,
        finalUrl: `${created.scan.requestedUrl}/`,
        engineVersion: "test",
        startedAt: at,
        finishedAt: at,
        report: { secret: "raw engine output stays private" },
        findings: [
          {
            category: "HEADERS",
            check: "Strict-Transport-Security",
            status: "FAIL",
            detail: "Header is missing",
            weight: 20,
            score: 0,
            recommendation: "Add HSTS",
            position: 0,
          },
        ],
      });
    },
  };
}

async function prismaHarness(): Promise<Harness> {
  const sites = createPrismaSiteStore(prisma);
  const { app, logs } = await createTestApp({
    env: ENV,
    auth: { store: createPrismaAuthStore(prisma), hasher: fastHasher(), pruneIntervalMs: 0 },
    sites: { store: sites },
    scans: { store: createPrismaScanStore(prisma), queue: new MemoryScanQueue() },
    sharing: { store: createPrismaShareStore(prisma) },
  });
  return {
    app,
    logs,
    async verify(siteId) {
      await prisma.site.update({ where: { id: siteId }, data: { verifiedAt: new Date() } });
    },
    async succeed(siteId, grade, score) {
      const site = await prisma.site.findUniqueOrThrow({ where: { id: siteId } });
      const at = new Date();
      await prisma.scan.create({
        data: {
          siteId,
          status: "SUCCEEDED",
          requestedUrl: site.url,
          finalUrl: `${site.url}/`,
          grade,
          score,
          engineVersion: "test",
          startedAt: at,
          finishedAt: at,
          report: { secret: "raw engine output stays private" },
          findings: {
            create: [
              {
                category: "HEADERS",
                check: "Strict-Transport-Security",
                status: "FAIL",
                detail: "Header is missing",
                weight: 20,
                score: 0,
                recommendation: "Add HSTS",
                position: 0,
              },
            ],
          },
        },
      });
    },
  };
}

async function signUp(app: FastifyInstance): Promise<Session> {
  userCounter += 1;
  const response = await register(app, `share${String(userCounter)}@example.test`);
  expect(response.statusCode).toBe(201);
  return sessionFrom(response);
}

function call(
  app: FastifyInstance,
  session: Session | null,
  method: "GET" | "PUT" | "POST" | "DELETE",
  url: string,
  options: { payload?: unknown; headers?: Record<string, string> } = {},
): Promise<LightMyRequestResponse> {
  return app.inject({
    method,
    url,
    headers: {
      origin: ORIGIN,
      ...(session === null ? {} : { cookie: session.cookie, "x-csrf-token": session.csrfToken }),
      ...options.headers,
    },
    ...(options.payload === undefined
      ? {}
      : { payload: options.payload as Record<string, unknown> }),
  });
}

/** An anonymous visitor from another site: no cookie, no Origin of ours. */
function visit(app: FastifyInstance, url: string, ip = "203.0.113.7") {
  return app.inject({ method: "GET", url, remoteAddress: ip });
}

async function addSite(
  app: FastifyInstance,
  session: Session,
): Promise<{ id: string; url: string; verificationToken: string }> {
  siteCounter += 1;
  const response = await call(app, session, "POST", "/sites", {
    payload: { name: "Private name", url: `shop${String(siteCounter)}.example.com` },
  });
  expect(response.statusCode, response.body).toBe(201);
  return response.json();
}

function errorCode(response: LightMyRequestResponse): string {
  return response.json<{ error: { code: string } }>().error.code;
}

async function sharedSite(h: Harness, session: Session) {
  const site = await addSite(h.app, session);
  await h.verify(site.id);
  const response = await call(h.app, session, "PUT", `/sites/${site.id}/share`);
  expect(response.statusCode, response.body).toBe(200);
  const share = response.json<PublicShare>();
  if (share.shareId === null) throw new Error("expected a share id");
  return { site, shareId: share.shareId };
}

describe.each([
  ["memory", memoryHarness],
  ["prisma", prismaHarness],
] as const)("share links (%s)", (_name, makeHarness) => {
  let h: Harness;
  beforeAll(async () => {
    h = await makeHarness();
  });
  afterAll(async () => {
    await h.app.close();
  });

  it("refuses to share until the domain is verified", async () => {
    const owner = await signUp(h.app);
    const site = await addSite(h.app, owner);
    const before = await call(h.app, owner, "GET", `/sites/${site.id}/share`);
    expect(before.json()).toEqual({
      enabled: false,
      shareId: null,
      sharedAt: null,
      verified: false,
    });
    const response = await call(h.app, owner, "PUT", `/sites/${site.id}/share`);
    expect(response.statusCode).toBe(409);
    expect(errorCode(response)).toBe("SITE_NOT_VERIFIED");
  });

  it("enables idempotently, rotates, and disables", async () => {
    const owner = await signUp(h.app);
    const { site, shareId } = await sharedSite(h, owner);

    const again = await call(h.app, owner, "PUT", `/sites/${site.id}/share`);
    expect(again.json<PublicShare>().shareId).toBe(shareId);

    const rotated = await call(h.app, owner, "POST", `/sites/${site.id}/share/rotate`);
    expect(rotated.statusCode).toBe(200);
    const next = rotated.json<PublicShare>().shareId ?? "";
    expect(next).not.toBe(shareId);
    expect((await visit(h.app, `/public/reports/${shareId}`)).statusCode).toBe(404);
    expect((await visit(h.app, `/public/reports/${next}`)).statusCode).toBe(200);

    const off = await call(h.app, owner, "DELETE", `/sites/${site.id}/share`);
    expect(off.statusCode).toBe(204);
    expect((await call(h.app, owner, "DELETE", `/sites/${site.id}/share`)).statusCode).toBe(204);
    expect((await visit(h.app, `/public/reports/${next}`)).statusCode).toBe(404);
    const rotateOff = await call(h.app, owner, "POST", `/sites/${site.id}/share/rotate`);
    expect(rotateOff.statusCode).toBe(409);
    expect(errorCode(rotateOff)).toBe("SHARING_DISABLED");
  });

  it("gives another user the same 404 as a missing site, for every method", async () => {
    const owner = await signUp(h.app);
    const intruder = await signUp(h.app);
    const { site, shareId } = await sharedSite(h, owner);
    for (const [method, suffix] of [
      ["GET", ""],
      ["PUT", ""],
      ["POST", "/rotate"],
      ["DELETE", ""],
    ] as const) {
      for (const id of [site.id, MISSING_ID, "not-a-uuid"]) {
        const response = await call(h.app, intruder, method, `/sites/${id}/share${suffix}`);
        expect(response.statusCode, `${method} ${id}`).toBe(404);
        expect(errorCode(response)).toBe("SITE_NOT_FOUND");
      }
    }
    // Still shared with the same link.
    expect((await visit(h.app, `/public/reports/${shareId}`)).statusCode).toBe(200);
  });

  it("serves a redacted report of the latest successful scan", async () => {
    const owner = await signUp(h.app);
    const { site, shareId } = await sharedSite(h, owner);
    const empty = await visit(h.app, `/public/reports/${shareId}`);
    expect(empty.json()).toEqual({ url: site.url, scan: null });

    await h.succeed(site.id, "C", 61);
    const response = await visit(h.app, `/public/reports/${shareId}`);
    expect(response.statusCode).toBe(200);
    expect(response.headers["cache-control"]).toBe("no-store");
    const report = response.json<PublicReport>();
    expect(report).toMatchObject({ url: site.url, scan: { grade: "C", score: 61 } });
    expect(report.scan?.findings).toEqual([
      {
        category: "headers",
        check: "Strict-Transport-Security",
        status: "fail",
        detail: "Header is missing",
        weight: 20,
        score: 0,
        recommendation: "Add HSTS",
      },
    ]);
    // Nothing that identifies the account, the site record or the raw engine output.
    for (const secret of [
      site.id,
      site.verificationToken,
      "Private name",
      "raw engine output",
      "verification",
    ]) {
      expect(response.body).not.toContain(secret);
    }
  });

  it("serves the badge for anyone, embeddable from other origins", async () => {
    const owner = await signUp(h.app);
    const { site, shareId } = await sharedSite(h, owner);
    const none = await visit(h.app, `/public/badges/${shareId}.svg`);
    expect(none.statusCode).toBe(200);
    expect(none.body).toContain("no scan yet");

    await h.succeed(site.id, "A", 97);
    const badge = await visit(h.app, `/public/badges/${shareId}.svg`);
    expect(badge.statusCode).toBe(200);
    expect(badge.headers["content-type"]).toBe(BADGE_CONTENT_TYPE);
    expect(badge.headers["cross-origin-resource-policy"]).toBe("cross-origin");
    expect(badge.headers["cache-control"]).toBe("public, max-age=300");
    expect(badge.headers["x-content-type-options"]).toBe("nosniff");
    expect(badge.headers["content-security-policy"]).toContain("default-src 'none'");
    expect(badge.body).toContain("A (97/100)");
  });
});

describe("public routes (memory)", () => {
  let h: Harness;
  beforeAll(async () => {
    h = await memoryHarness();
  });
  afterAll(async () => {
    await h.app.close();
  });

  it("answers every kind of bad id with the same 404", async () => {
    const owner = await signUp(h.app);
    const { site, shareId } = await sharedSite(h, owner);
    await call(h.app, owner, "DELETE", `/sites/${site.id}/share`);
    const bodies = new Set<string>();
    for (const id of [shareId, generateShareId(), "short", "%2e%2e%2fsites", site.id]) {
      const response = await visit(h.app, `/public/reports/${id}`);
      expect(response.statusCode, id).toBe(404);
      const body = response.json<{ error: { code: string; message: string } }>().error;
      bodies.add(`${body.code}:${body.message}`);
    }
    expect([...bodies]).toEqual(["REPORT_NOT_FOUND:Report not found"]);
  });

  it("renders a 'not found' badge with a 404 for dead or malformed links", async () => {
    for (const file of [`${generateShareId()}.svg`, generateShareId(), "x.svg"]) {
      const response = await visit(h.app, `/public/badges/${file}`);
      expect(response.statusCode, file).toBe(404);
      expect(response.headers["content-type"]).toBe(BADGE_CONTENT_TYPE);
      expect(response.headers["cache-control"]).toBe("no-store");
      expect(response.body).toContain("not found");
    }
  });

  it("stops serving a site that is deleted", async () => {
    const owner = await signUp(h.app);
    const { site, shareId } = await sharedSite(h, owner);
    expect((await call(h.app, owner, "DELETE", `/sites/${site.id}`)).statusCode).toBe(204);
    expect((await visit(h.app, `/public/reports/${shareId}`)).statusCode).toBe(404);
  });

  it("requires a session and CSRF token to change sharing", async () => {
    const owner = await signUp(h.app);
    const site = await addSite(h.app, owner);
    await h.verify(site.id);
    const anonymous = await call(h.app, null, "PUT", `/sites/${site.id}/share`);
    expect(anonymous.statusCode).toBe(401);
    const noToken = await h.app.inject({
      method: "PUT",
      url: `/sites/${site.id}/share`,
      headers: { origin: ORIGIN, cookie: owner.cookie },
    });
    expect(noToken.statusCode).toBe(403);
    const crossSite = await call(h.app, owner, "PUT", `/sites/${site.id}/share`, {
      headers: { origin: "https://evil.example" },
    });
    expect(crossSite.statusCode).toBe(403);
    const state = await call(h.app, owner, "GET", `/sites/${site.id}/share`);
    expect(state.json<PublicShare>().enabled).toBe(false);
  });

  it("rejects a request body it doesn't understand", async () => {
    const owner = await signUp(h.app);
    const site = await addSite(h.app, owner);
    await h.verify(site.id);
    const response = await call(h.app, owner, "PUT", `/sites/${site.id}/share`, {
      payload: { shareId: "chosen-by-the-client" },
    });
    expect(response.statusCode).toBe(400);
  });

  it("never writes a share id to the logs", async () => {
    const owner = await signUp(h.app);
    const { shareId } = await sharedSite(h, owner);
    await visit(h.app, `/public/reports/${shareId}`);
    await visit(h.app, `/public/badges/${shareId}.svg`);
    expect(h.logs.text()).not.toContain(shareId);
    expect(h.logs.text()).toContain("/public/badges/[share-id]");
  });
});

describe("public rate limit", () => {
  it("limits anonymous requests per IP and says when to retry", async () => {
    let now = 0;
    const h = await memoryHarness({
      env: { PUBLIC_RATE_LIMIT_PER_IP: "3" },
      rateLimiter: new MemoryRateLimiter({ windowMs: 60_000, now: () => now }),
    });
    try {
      const id = generateShareId();
      for (let i = 0; i < 3; i += 1) {
        expect((await visit(h.app, `/public/badges/${id}.svg`, "198.51.100.1")).statusCode).toBe(
          404,
        );
      }
      const limited = await visit(h.app, `/public/reports/${id}`, "198.51.100.1");
      expect(limited.statusCode).toBe(429);
      expect(limited.headers["retry-after"]).toBe("60");
      // Another address has its own budget, and the window resets.
      expect((await visit(h.app, `/public/reports/${id}`, "198.51.100.2")).statusCode).toBe(404);
      now = 60_000;
      expect((await visit(h.app, `/public/reports/${id}`, "198.51.100.1")).statusCode).toBe(404);
    } finally {
      await h.app.close();
    }
  });

  it("can turn badge caching off", async () => {
    const h = await memoryHarness({ env: { PUBLIC_BADGE_MAX_AGE_SECONDS: "0" } });
    try {
      const owner = await signUp(h.app);
      const { shareId } = await sharedSite(h, owner);
      const badge = await visit(h.app, `/public/badges/${shareId}.svg`);
      expect(badge.headers["cache-control"]).toBe("no-store");
    } finally {
      await h.app.close();
    }
  });
});

describe("buildApp", () => {
  it("refuses sharing without sites", async () => {
    const sites = new MemorySiteStore();
    await expect(
      createTestApp({
        sharing: { store: new MemoryShareStore(sites, new MemoryScanStore(sites)) },
      }),
    ).rejects.toThrow("`sharing` requires `sites`");
  });
});

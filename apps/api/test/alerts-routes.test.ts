/**
 * Alert-rule routes over HTTP, on the memory stores and on Postgres (PGlite
 * on 127.0.0.1) through the Prisma stores. Nothing here sends an alert: the
 * API only manages rules, and no traffic leaves the test process.
 */
import { createPrismaClient, type PrismaClient } from "@header-auditor/db";
import type { FastifyInstance, LightMyRequestResponse } from "fastify";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { createPrismaAlertStore } from "../src/alerts/prisma-store.js";
import type { PublicAlertRule } from "../src/alerts/routes.js";
import { MemoryAlertStore } from "../src/alerts/store.js";
import { createPrismaAuthStore } from "../src/auth/prisma-store.js";
import { MemoryAuthStore } from "../src/auth/store.js";
import type { Env } from "../src/config.js";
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

const ENV: Env = { AUTH_COOKIE_SECURE: "false", ALERTS_MAX_RULES_PER_SITE: "3" };
const MISSING_ID = "00000000-0000-4000-8000-000000000000";
const SECRET = "AbcdefghijklmnopqrstuvwxyzABCDEFGHIJ-_01234";
const HOOK = "https://hooks.example.com/services/T000/B000/XXXXSECRETPATH";
let userCounter = 0;
let siteCounter = 0;

interface Harness {
  readonly app: FastifyInstance;
  readonly logs: LogCapture;
}

const fixedSecret = () => SECRET;

async function memoryHarness(): Promise<Harness> {
  const sites = new MemorySiteStore();
  return createTestApp({
    env: ENV,
    auth: { store: new MemoryAuthStore(), hasher: fastHasher(), pruneIntervalMs: 0 },
    sites: { store: sites },
    alerts: { store: new MemoryAlertStore(sites), generateSecret: fixedSecret },
  });
}

async function prismaHarness(): Promise<Harness> {
  return createTestApp({
    env: ENV,
    auth: { store: createPrismaAuthStore(prisma), hasher: fastHasher(), pruneIntervalMs: 0 },
    sites: { store: createPrismaSiteStore(prisma) },
    alerts: { store: createPrismaAlertStore(prisma), generateSecret: fixedSecret },
  });
}

async function signUp(app: FastifyInstance): Promise<{ session: Session; email: string }> {
  userCounter += 1;
  const email = `Alerts${String(userCounter)}@Example.test`;
  const response = await register(app, email);
  expect(response.statusCode).toBe(201);
  return { session: sessionFrom(response), email: email.toLowerCase() };
}

function call(
  app: FastifyInstance,
  session: Session | null,
  method: "GET" | "POST" | "PATCH" | "DELETE",
  url: string,
  payload?: unknown,
  headers: Record<string, string> = {},
): Promise<LightMyRequestResponse> {
  return app.inject({
    method,
    url,
    headers: {
      origin: ORIGIN,
      ...(session === null ? {} : { cookie: session.cookie, "x-csrf-token": session.csrfToken }),
      ...headers,
    },
    ...(payload === undefined ? {} : { payload: payload as Record<string, unknown> }),
  });
}

async function addSite(app: FastifyInstance, session: Session): Promise<string> {
  siteCounter += 1;
  const response = await call(app, session, "POST", "/sites", {
    name: "Shop",
    url: `alerts${String(siteCounter)}.example.com`,
  });
  expect(response.statusCode, response.body).toBe(201);
  return response.json<{ id: string }>().id;
}

function errorOf(response: LightMyRequestResponse) {
  return response.json<{ error: { code: string; details?: { path: string; message: string }[] } }>()
    .error;
}

describe("buildApp", () => {
  it("refuses alerts without sites", async () => {
    const sites = new MemorySiteStore();
    await expect(createTestApp({ alerts: { store: new MemoryAlertStore(sites) } })).rejects.toThrow(
      /`alerts` requires `sites`/,
    );
  });
});

describe.each([
  ["memory", memoryHarness],
  ["prisma", prismaHarness],
] as const)("alert rules (%s)", (_name, makeHarness) => {
  let h: Harness;
  beforeAll(async () => {
    h = await makeHarness();
  });
  afterAll(async () => {
    await h.app.close();
  });

  it("creates an email rule addressed to the account, and lists it", async () => {
    const { session, email } = await signUp(h.app);
    const site = await addSite(h.app, session);
    const empty = await call(h.app, session, "GET", `/sites/${site}/alerts`);
    expect(empty.json()).toEqual({ items: [] });

    const created = await call(h.app, session, "POST", `/sites/${site}/alerts`, {
      kind: "grade_drop",
      channel: "email",
    });
    expect(created.statusCode, created.body).toBe(201);
    const rule = created.json<PublicAlertRule>();
    expect(rule).toMatchObject({
      kind: "grade_drop",
      channel: "email",
      target: email,
      certExpiryDays: null,
      enabled: true,
      webhookSecret: null,
      lastDelivery: null,
    });
    const list = await call(h.app, session, "GET", `/sites/${site}/alerts`);
    expect(list.json<{ items: PublicAlertRule[] }>().items).toEqual([rule]);
  });

  it("refuses an email target: mail only goes to the signed-in address", async () => {
    const { session } = await signUp(h.app);
    const site = await addSite(h.app, session);
    const response = await call(h.app, session, "POST", `/sites/${site}/alerts`, {
      kind: "grade_drop",
      channel: "email",
      target: "victim@example.com",
    });
    expect(response.statusCode).toBe(400);
    expect(errorOf(response).code).toBe("VALIDATION_FAILED");
  });

  it("creates a webhook certificate rule with a signing secret and default days", async () => {
    const { session } = await signUp(h.app);
    const site = await addSite(h.app, session);
    const response = await call(h.app, session, "POST", `/sites/${site}/alerts`, {
      kind: "cert_expiry",
      channel: "webhook",
      target: HOOK,
    });
    expect(response.statusCode, response.body).toBe(201);
    expect(response.json<PublicAlertRule>()).toMatchObject({
      kind: "cert_expiry",
      channel: "webhook",
      target: HOOK,
      certExpiryDays: 14,
      webhookSecret: SECRET,
    });
  });

  it("keeps webhook URLs and secrets out of the logs", async () => {
    const { session } = await signUp(h.app);
    const site = await addSite(h.app, session);
    const response = await call(h.app, session, "POST", `/sites/${site}/alerts`, {
      kind: "grade_drop",
      channel: "webhook",
      target: HOOK,
    });
    expect(response.statusCode).toBe(201);
    expect(h.logs.text()).toContain("alert rule created");
    expect(h.logs.text()).not.toContain("XXXXSECRETPATH");
    expect(h.logs.text()).not.toContain(SECRET);
  });

  it.each([
    [{ kind: "grade_drop", channel: "webhook", target: "http://hooks.example.com/x" }, "target"],
    [{ kind: "grade_drop", channel: "webhook", target: "https://127.0.0.1/x" }, "target"],
    [{ kind: "grade_drop", channel: "webhook", target: "https://localhost/x" }, "target"],
    [{ kind: "grade_drop", channel: "webhook" }, "target"],
    [{ kind: "grade_drop", channel: "sms" }, "channel"],
    [{ kind: "score_drop", channel: "email" }, "kind"],
    [{ kind: "cert_expiry", channel: "email", certExpiryDays: 0 }, "certExpiryDays"],
    [{ kind: "cert_expiry", channel: "email", certExpiryDays: 366 }, "certExpiryDays"],
    [{ kind: "cert_expiry", channel: "email", certExpiryDays: 1.5 }, "certExpiryDays"],
    [{ kind: "grade_drop", channel: "email", certExpiryDays: 14 }, "certExpiryDays"],
    [{ kind: "grade_drop", channel: "email", enabled: false }, "<root>"],
  ])("rejects %j", async (payload, path) => {
    const { session } = await signUp(h.app);
    const site = await addSite(h.app, session);
    const response = await call(h.app, session, "POST", `/sites/${site}/alerts`, payload);
    expect(response.statusCode, response.body).toBe(400);
    const error = errorOf(response);
    expect(error.code).toBe("VALIDATION_FAILED");
    expect(error.details?.map((d) => d.path)).toContain(path);
  });

  it("answers 409 for a duplicate and past the per-site limit", async () => {
    const { session } = await signUp(h.app);
    const site = await addSite(h.app, session);
    const post = (payload: unknown) =>
      call(h.app, session, "POST", `/sites/${site}/alerts`, payload);
    expect((await post({ kind: "grade_drop", channel: "email" })).statusCode).toBe(201);
    const duplicate = await post({ kind: "grade_drop", channel: "email" });
    expect(duplicate.statusCode).toBe(409);
    expect(errorOf(duplicate).code).toBe("ALERT_RULE_EXISTS");
    expect((await post({ kind: "cert_expiry", channel: "email" })).statusCode).toBe(201);
    expect((await post({ kind: "grade_drop", channel: "webhook", target: HOOK })).statusCode).toBe(
      201,
    );
    const over = await post({ kind: "cert_expiry", channel: "webhook", target: HOOK });
    expect(over.statusCode).toBe(409);
    expect(errorOf(over).code).toBe("ALERT_RULE_LIMIT");
  });

  it("updates and deletes a rule", async () => {
    const { session } = await signUp(h.app);
    const site = await addSite(h.app, session);
    const created = await call(h.app, session, "POST", `/sites/${site}/alerts`, {
      kind: "cert_expiry",
      channel: "email",
      certExpiryDays: 30,
    });
    const id = created.json<PublicAlertRule>().id;
    const url = `/sites/${site}/alerts/${id}`;

    const patched = await call(h.app, session, "PATCH", url, { enabled: false, certExpiryDays: 7 });
    expect(patched.statusCode, patched.body).toBe(200);
    expect(patched.json<PublicAlertRule>()).toMatchObject({ enabled: false, certExpiryDays: 7 });

    expect((await call(h.app, session, "PATCH", url, {})).statusCode).toBe(400);
    expect((await call(h.app, session, "PATCH", url, { target: HOOK })).statusCode).toBe(400);

    const removed = await call(h.app, session, "DELETE", url);
    expect(removed.statusCode).toBe(204);
    const again = await call(h.app, session, "DELETE", url);
    expect(again.statusCode).toBe(404);
    expect(errorOf(again).code).toBe("ALERT_RULE_NOT_FOUND");
  });

  it("refuses certExpiryDays on a grade-drop rule", async () => {
    const { session } = await signUp(h.app);
    const site = await addSite(h.app, session);
    const created = await call(h.app, session, "POST", `/sites/${site}/alerts`, {
      kind: "grade_drop",
      channel: "email",
    });
    const id = created.json<PublicAlertRule>().id;
    const response = await call(h.app, session, "PATCH", `/sites/${site}/alerts/${id}`, {
      certExpiryDays: 7,
    });
    expect(response.statusCode).toBe(400);
    expect(errorOf(response).details).toEqual([
      { path: "certExpiryDays", message: "only applies to cert_expiry rules" },
    ]);
  });

  it("hides another user's site and rules behind 404s", async () => {
    const owner = await signUp(h.app);
    const stranger = await signUp(h.app);
    const site = await addSite(h.app, owner.session);
    const created = await call(h.app, owner.session, "POST", `/sites/${site}/alerts`, {
      kind: "grade_drop",
      channel: "email",
    });
    const id = created.json<PublicAlertRule>().id;
    const s = stranger.session;

    const list = await call(h.app, s, "GET", `/sites/${site}/alerts`);
    expect(list.statusCode).toBe(404);
    expect(errorOf(list).code).toBe("SITE_NOT_FOUND");
    const create = await call(h.app, s, "POST", `/sites/${site}/alerts`, {
      kind: "grade_drop",
      channel: "email",
    });
    expect(create.statusCode).toBe(404);
    expect(
      (await call(h.app, s, "PATCH", `/sites/${site}/alerts/${id}`, { enabled: false })).statusCode,
    ).toBe(404);
    expect((await call(h.app, s, "DELETE", `/sites/${site}/alerts/${id}`)).statusCode).toBe(404);

    // The owner's rule is untouched.
    const mine = await call(h.app, owner.session, "GET", `/sites/${site}/alerts`);
    expect(mine.json<{ items: PublicAlertRule[] }>().items[0]?.enabled).toBe(true);
  });

  it("answers 404 for malformed and missing ids", async () => {
    const { session } = await signUp(h.app);
    const site = await addSite(h.app, session);
    expect((await call(h.app, session, "GET", `/sites/not-a-uuid/alerts`)).statusCode).toBe(404);
    expect((await call(h.app, session, "GET", `/sites/${MISSING_ID}/alerts`)).statusCode).toBe(404);
    const bad = await call(h.app, session, "DELETE", `/sites/${site}/alerts/nope`);
    expect(bad.statusCode).toBe(404);
    expect(errorOf(bad).code).toBe("ALERT_RULE_NOT_FOUND");
  });

  it("requires a session and a CSRF token", async () => {
    const { session } = await signUp(h.app);
    const site = await addSite(h.app, session);
    expect((await call(h.app, null, "GET", `/sites/${site}/alerts`)).statusCode).toBe(401);
    const noCsrf = await h.app.inject({
      method: "POST",
      url: `/sites/${site}/alerts`,
      headers: { origin: ORIGIN, cookie: session.cookie },
      payload: { kind: "grade_drop", channel: "email" },
    });
    expect(noCsrf.statusCode).toBe(403);
  });
});

/**
 * The worker's alert store contract on MemoryWorkerAlertStore and on Postgres
 * (PGlite, 127.0.0.1): context loading, and the claim/finish cycle that keeps
 * each alert to one send.
 */
import { createPrismaClient, type PrismaClient } from "@header-auditor/db";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import type { AlertRule } from "../src/alerts/evaluate.js";
import { createPrismaWorkerAlertStore } from "../src/alerts/prisma-store.js";
import { MemoryWorkerAlertStore, type WorkerAlertStore } from "../src/alerts/store.js";
import type { Grade } from "../src/store.js";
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

const SECRET = "AbcdefghijklmnopqrstuvwxyzABCDEFGHIJ-_01234";
const T0 = new Date("2026-12-02T08:00:00.000Z");
const at = (minutes: number) => new Date(T0.getTime() + minutes * 60_000);
let counter = 0;

type RuleSeed = Omit<AlertRule, "id"> & { readonly enabled?: boolean };

interface Fixture {
  readonly store: WorkerAlertStore;
  addSite(name: string): Promise<string>;
  /** A finished scan; grade null means FAILED. */
  addScan(siteId: string, grade: Grade | null, createdAt: Date): Promise<string>;
  addRule(siteId: string, rule: RuleSeed): Promise<string>;
  deliveries(ruleId: string): Promise<{ status: string; attempts: number; error: string | null }[]>;
  lastTriggeredAt(ruleId: string): Promise<Date | null>;
}

function memoryFixture(): Fixture {
  const store = new MemoryWorkerAlertStore();
  return {
    store,
    addSite(name) {
      const id = crypto.randomUUID();
      store.sites.set(id, { id, name, url: `https://${id}.example.test` });
      return Promise.resolve(id);
    },
    addScan(siteId, grade, createdAt) {
      const scanId = crypto.randomUUID();
      store.scans.set(scanId, {
        scanId,
        siteId,
        createdAt,
        grade,
        score: grade === null ? null : 70,
      });
      return Promise.resolve(scanId);
    },
    addRule(siteId, rule) {
      const id = crypto.randomUUID();
      store.rules.set(id, { ...rule, id, siteId, enabled: rule.enabled ?? true });
      return Promise.resolve(id);
    },
    deliveries: (ruleId) =>
      Promise.resolve(
        store.deliveries
          .filter((d) => d.ruleId === ruleId)
          .map(({ status, attempts, error }) => ({ status, attempts, error })),
      ),
    lastTriggeredAt: (ruleId) => Promise.resolve(store.lastTriggered.get(ruleId) ?? null),
  };
}

function prismaFixture(): Fixture {
  return {
    store: createPrismaWorkerAlertStore(prisma),
    async addSite(name) {
      counter += 1;
      const user = await prisma.user.create({
        data: { email: `alerts-worker${String(counter)}@example.test`, passwordHash: "x" },
      });
      const site = await prisma.site.create({
        data: {
          ownerId: user.id,
          name,
          url: `https://alerts${String(counter)}.example.test`,
          verificationToken: `${"b".repeat(56)}${String(counter).padStart(8, "0")}`,
        },
      });
      return site.id;
    },
    async addScan(siteId, grade, createdAt) {
      const scan = await prisma.scan.create({
        data: {
          siteId,
          requestedUrl: "https://alerts.example.test",
          createdAt,
          startedAt: createdAt,
          finishedAt: createdAt,
          ...(grade === null
            ? { status: "FAILED", error: "The site did not respond in time." }
            : {
                status: "SUCCEEDED",
                grade,
                score: 70,
                httpStatus: 200,
                finalUrl: "https://a.test/",
              }),
        },
      });
      return scan.id;
    },
    async addRule(siteId, rule) {
      const row = await prisma.alertRule.create({
        data: { siteId, ...rule },
      });
      return row.id;
    },
    deliveries: (ruleId) =>
      prisma.alertDelivery.findMany({
        where: { ruleId },
        orderBy: { createdAt: "asc" },
        select: { status: true, attempts: true, error: true },
      }),
    async lastTriggeredAt(ruleId) {
      const rule = await prisma.alertRule.findUniqueOrThrow({ where: { id: ruleId } });
      return rule.lastTriggeredAt;
    },
  };
}

const EMAIL_DROP: RuleSeed = {
  kind: "GRADE_DROP",
  channel: "EMAIL",
  target: "owner@example.test",
  certExpiryDays: null,
  webhookSecret: null,
};

describe.each([
  ["memory", memoryFixture],
  ["prisma", prismaFixture],
])("WorkerAlertStore (%s)", (_name, makeFixture) => {
  let fx: Fixture;
  beforeAll(() => {
    fx = makeFixture();
  });

  it("loads the site, its enabled rules and the previous successful scan", async () => {
    const site = await fx.addSite("Shop");
    const older = await fx.addScan(site, "C", at(0));
    const previous = await fx.addScan(site, "A", at(10));
    await fx.addScan(site, null, at(20)); // failed scans don't count
    const current = await fx.addScan(site, "D", at(30));
    await fx.addScan(site, "B", at(40)); // a later scan isn't "previous"
    const email = await fx.addRule(site, EMAIL_DROP);
    await fx.addRule(site, {
      ...EMAIL_DROP,
      kind: "CERT_EXPIRY",
      certExpiryDays: 7,
      enabled: false,
    });
    const hook = await fx.addRule(site, {
      kind: "CERT_EXPIRY",
      channel: "WEBHOOK",
      target: "https://hooks.example.com/x",
      certExpiryDays: 30,
      webhookSecret: SECRET,
    });

    const context = await fx.store.loadContext(current);
    expect(context?.site).toMatchObject({ id: site, name: "Shop" });
    expect(context?.previous).toEqual({ scanId: previous, grade: "A", score: 70 });
    expect(context?.rules.map((r) => r.id).sort()).toEqual([email, hook].sort());
    expect(context?.rules.find((r) => r.id === hook)).toEqual({
      id: hook,
      kind: "CERT_EXPIRY",
      channel: "WEBHOOK",
      target: "https://hooks.example.com/x",
      certExpiryDays: 30,
      webhookSecret: SECRET,
    });

    // The oldest scan has no predecessor.
    expect((await fx.store.loadContext(older))?.previous).toBeNull();
  });

  it("returns null for a scan that doesn't exist", async () => {
    expect(await fx.store.loadContext("00000000-0000-4000-8000-000000000000")).toBeNull();
  });

  it("claims a (rule, key) once, and marks it sent", async () => {
    const site = await fx.addSite("Once");
    const scan = await fx.addScan(site, "D", at(0));
    const rule = await fx.addRule(site, EMAIL_DROP);
    const claim = await fx.store.claimDelivery(rule, scan, "grade-drop:x", 3);
    expect(claim).toMatchObject({ ruleId: rule, attempt: 1 });
    // A second worker (or a redelivered job) gets nothing while it's in flight, and after.
    expect(await fx.store.claimDelivery(rule, scan, "grade-drop:x", 3)).toBeNull();
    if (claim === null) throw new Error("expected a claim");
    await fx.store.finishDelivery(claim, { ok: true }, at(1));
    expect(await fx.store.claimDelivery(rule, scan, "grade-drop:x", 3)).toBeNull();
    expect(await fx.deliveries(rule)).toEqual([{ status: "SENT", attempts: 1, error: null }]);
    expect(await fx.lastTriggeredAt(rule)).toEqual(at(1));
  });

  it("lets a failed delivery be retried, up to maxAttempts", async () => {
    const site = await fx.addSite("Retry");
    const scan = await fx.addScan(site, "D", at(0));
    const rule = await fx.addRule(site, EMAIL_DROP);
    const failure = { ok: false as const, error: "The webhook answered with HTTP 500." };
    for (const attempt of [1, 2]) {
      const claim = await fx.store.claimDelivery(rule, scan, "cert-expiry:k", 2);
      expect(claim?.attempt).toBe(attempt);
      if (claim === null) throw new Error("expected a claim");
      await fx.store.finishDelivery(claim, failure, at(attempt));
    }
    expect(await fx.store.claimDelivery(rule, scan, "cert-expiry:k", 2)).toBeNull();
    expect(await fx.deliveries(rule)).toEqual([
      { status: "FAILED", attempts: 2, error: failure.error },
    ]);
    expect(await fx.lastTriggeredAt(rule)).toBeNull();
  });

  it("keeps keys separate per rule", async () => {
    const site = await fx.addSite("Keys");
    const scan = await fx.addScan(site, "D", at(0));
    const a = await fx.addRule(site, EMAIL_DROP);
    const b = await fx.addRule(site, { ...EMAIL_DROP, target: "other@example.test" });
    expect(await fx.store.claimDelivery(a, scan, "same", 3)).not.toBeNull();
    expect(await fx.store.claimDelivery(b, scan, "same", 3)).not.toBeNull();
  });
});

describe("Prisma store edge cases", () => {
  it("claims nothing for a rule deleted a moment ago", async () => {
    const fx = prismaFixture();
    const site = await fx.addSite("Gone");
    const scan = await fx.addScan(site, "D", at(0));
    const rule = await fx.addRule(site, EMAIL_DROP);
    await prisma.alertRule.delete({ where: { id: rule } });
    expect(await fx.store.claimDelivery(rule, scan, "k", 3)).toBeNull();
  });
});

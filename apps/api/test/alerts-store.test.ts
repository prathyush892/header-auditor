/**
 * The AlertStore contract, run against MemoryAlertStore and the Prisma store
 * on PGlite (127.0.0.1), so the memory store used by route tests and dev-api
 * can't drift from what Postgres does.
 */
import { createPrismaClient, type PrismaClient } from "@header-auditor/db";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { createPrismaAlertStore } from "../src/alerts/prisma-store.js";
import {
  type AlertStore,
  type DeliveryRecord,
  MemoryAlertStore,
  type NewAlertRule,
} from "../src/alerts/store.js";
import { createPrismaSiteStore } from "../src/sites/prisma-store.js";
import { generateVerificationToken } from "../src/sites/routes.js";
import { MemorySiteStore, type SiteStore } from "../src/sites/store.js";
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

const HASH = "$argon2id$v=19$m=64,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2g";
const MISSING_ID = "00000000-0000-4000-8000-000000000000";
const SECRET = "AbcdefghijklmnopqrstuvwxyzABCDEFGHIJ-_01234";
let counter = 0;

interface Fixture {
  readonly sites: SiteStore;
  readonly alerts: AlertStore;
  newOwner(): Promise<string>;
  /** What the worker writes after a send. */
  recordDelivery(siteId: string, ruleId: string, delivery: DeliveryRecord): Promise<void>;
}

function memoryFixture(): Fixture {
  const sites = new MemorySiteStore();
  const alerts = new MemoryAlertStore(sites);
  return {
    sites,
    alerts,
    newOwner: () => Promise.resolve(crypto.randomUUID()),
    recordDelivery(_siteId, ruleId, delivery) {
      alerts.recordDelivery(ruleId, delivery);
      return Promise.resolve();
    },
  };
}

function prismaFixture(): Fixture {
  return {
    sites: createPrismaSiteStore(prisma),
    alerts: createPrismaAlertStore(prisma),
    async newOwner() {
      counter += 1;
      const user = await prisma.user.create({
        data: { email: `alertowner${String(counter)}@example.test`, passwordHash: HASH },
      });
      return user.id;
    },
    async recordDelivery(siteId, ruleId, delivery) {
      const site = await prisma.site.findUniqueOrThrow({ where: { id: siteId } });
      const scan = await prisma.scan.create({
        data: {
          siteId,
          status: "FAILED",
          requestedUrl: site.url,
          error: "x",
          finishedAt: delivery.createdAt,
        },
      });
      counter += 1;
      await prisma.alertDelivery.create({
        data: {
          ruleId,
          scanId: scan.id,
          dedupeKey: `test:${String(counter)}`,
          status: delivery.status,
          error: delivery.error,
          createdAt: delivery.createdAt,
          sentAt: delivery.sentAt,
        },
      });
    },
  };
}

async function newSite(fx: Fixture, ownerId: string): Promise<string> {
  counter += 1;
  const site = await fx.sites.createSite(
    {
      ownerId,
      name: `Alert site ${String(counter)}`,
      url: `https://alerts${String(counter)}.example.test`,
      verificationToken: generateVerificationToken(),
      schedule: "NONE",
      firstPartyHosts: [],
    },
    100,
  );
  return site.id;
}

const EMAIL_DROP: NewAlertRule = {
  kind: "GRADE_DROP",
  channel: "EMAIL",
  target: "owner@example.test",
  certExpiryDays: null,
  webhookSecret: null,
};

const WEBHOOK_CERT: NewAlertRule = {
  kind: "CERT_EXPIRY",
  channel: "WEBHOOK",
  target: "https://hooks.example.com/abc",
  certExpiryDays: 21,
  webhookSecret: SECRET,
};

describe.each([
  ["memory", memoryFixture],
  ["prisma", prismaFixture],
])("AlertStore (%s)", (_name, makeFixture) => {
  let fx: Fixture;
  let owner: string;
  let site: string;

  beforeAll(async () => {
    fx = makeFixture();
    owner = await fx.newOwner();
  });

  it("creates rules and lists them oldest first, with no delivery yet", async () => {
    site = await newSite(fx, owner);
    const a = await fx.alerts.createRule(owner, site, EMAIL_DROP, 10);
    const b = await fx.alerts.createRule(owner, site, WEBHOOK_CERT, 10);
    if (a.kind !== "ok" || b.kind !== "ok") throw new Error("create failed");
    expect(a.rule).toMatchObject({
      siteId: site,
      kind: "GRADE_DROP",
      channel: "EMAIL",
      target: "owner@example.test",
      certExpiryDays: null,
      webhookSecret: null,
      enabled: true,
      lastTriggeredAt: null,
      lastDelivery: null,
    });
    expect(b.rule).toMatchObject({ certExpiryDays: 21, webhookSecret: SECRET });
    const list = await fx.alerts.listRules(owner, site);
    expect(list?.map((r) => r.id)).toEqual([a.rule.id, b.rule.id]);
  });

  it("refuses a duplicate and enforces the per-site limit", async () => {
    const s = await newSite(fx, owner);
    expect((await fx.alerts.createRule(owner, s, EMAIL_DROP, 2)).kind).toBe("ok");
    expect(await fx.alerts.createRule(owner, s, EMAIL_DROP, 2)).toEqual({ kind: "exists" });
    expect((await fx.alerts.createRule(owner, s, WEBHOOK_CERT, 2)).kind).toBe("ok");
    expect(
      await fx.alerts.createRule(
        owner,
        s,
        { ...WEBHOOK_CERT, target: "https://x.example.com/" },
        2,
      ),
    ).toEqual({ kind: "limit", max: 2 });
    // At the limit, a duplicate still says "exists": the more useful answer.
    expect(await fx.alerts.createRule(owner, s, EMAIL_DROP, 2)).toEqual({ kind: "exists" });
  });

  it("is invisible through another owner, and for missing sites", async () => {
    const stranger = await fx.newOwner();
    const s = await newSite(fx, owner);
    const created = await fx.alerts.createRule(owner, s, EMAIL_DROP, 10);
    if (created.kind !== "ok") throw new Error("create failed");
    const id = created.rule.id;
    expect(await fx.alerts.listRules(stranger, s)).toBeNull();
    expect(await fx.alerts.listRules(owner, MISSING_ID)).toBeNull();
    expect(await fx.alerts.findRule(stranger, s, id)).toBeNull();
    expect(await fx.alerts.createRule(stranger, s, WEBHOOK_CERT, 10)).toEqual({
      kind: "site_not_found",
    });
    expect(await fx.alerts.updateRule(stranger, s, id, { enabled: false })).toBeNull();
    expect(await fx.alerts.deleteRule(stranger, s, id)).toBe(false);
    // The rule is untouched.
    expect((await fx.alerts.findRule(owner, s, id))?.enabled).toBe(true);
  });

  it("can't reach a rule through a different site of the same owner", async () => {
    const s1 = await newSite(fx, owner);
    const s2 = await newSite(fx, owner);
    const created = await fx.alerts.createRule(owner, s1, EMAIL_DROP, 10);
    if (created.kind !== "ok") throw new Error("create failed");
    expect(await fx.alerts.findRule(owner, s2, created.rule.id)).toBeNull();
    expect(await fx.alerts.deleteRule(owner, s2, created.rule.id)).toBe(false);
  });

  it("updates enabled and certExpiryDays, but days only on a certificate rule", async () => {
    const s = await newSite(fx, owner);
    const drop = await fx.alerts.createRule(owner, s, EMAIL_DROP, 10);
    const cert = await fx.alerts.createRule(owner, s, WEBHOOK_CERT, 10);
    if (drop.kind !== "ok" || cert.kind !== "ok") throw new Error("create failed");
    const updated = await fx.alerts.updateRule(owner, s, cert.rule.id, {
      enabled: false,
      certExpiryDays: 7,
    });
    expect(updated).toMatchObject({ enabled: false, certExpiryDays: 7 });
    const unchanged = await fx.alerts.updateRule(owner, s, drop.rule.id, { certExpiryDays: 7 });
    expect(unchanged?.certExpiryDays).toBeNull();
  });

  it("shows the most recent delivery", async () => {
    const s = await newSite(fx, owner);
    const created = await fx.alerts.createRule(owner, s, EMAIL_DROP, 10);
    if (created.kind !== "ok") throw new Error("create failed");
    const id = created.rule.id;
    await fx.recordDelivery(s, id, {
      status: "SENT",
      error: null,
      createdAt: new Date("2026-12-01T10:00:00.000Z"),
      sentAt: new Date("2026-12-01T10:00:01.000Z"),
    });
    const failed: DeliveryRecord = {
      status: "FAILED",
      error: "The webhook answered with HTTP 500.",
      createdAt: new Date("2026-12-02T10:00:00.000Z"),
      sentAt: null,
    };
    await fx.recordDelivery(s, id, failed);
    expect((await fx.alerts.findRule(owner, s, id))?.lastDelivery).toEqual(failed);
    expect((await fx.alerts.listRules(owner, s))?.[0]?.lastDelivery).toEqual(failed);
  });

  it("deletes a rule, and deleting the site deletes its rules", async () => {
    const s = await newSite(fx, owner);
    const a = await fx.alerts.createRule(owner, s, EMAIL_DROP, 10);
    const b = await fx.alerts.createRule(owner, s, WEBHOOK_CERT, 10);
    if (a.kind !== "ok" || b.kind !== "ok") throw new Error("create failed");
    expect(await fx.alerts.deleteRule(owner, s, a.rule.id)).toBe(true);
    expect(await fx.alerts.deleteRule(owner, s, a.rule.id)).toBe(false);
    expect((await fx.alerts.listRules(owner, s))?.map((r) => r.id)).toEqual([b.rule.id]);
    expect(await fx.sites.deleteSite(owner, s)).toBe(true);
    expect(await fx.alerts.findRule(owner, s, b.rule.id)).toBeNull();
  });
});

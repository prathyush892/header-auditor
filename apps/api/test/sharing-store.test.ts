/**
 * The ShareStore contract, run against MemoryShareStore and the Prisma store
 * on PGlite (127.0.0.1), so the in-memory store used by route tests and
 * dev-api can't drift from what Postgres does.
 */
import { createPrismaClient, type PrismaClient } from "@header-auditor/db";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { type FindingRecord, MemoryScanStore, type ScanGrade } from "../src/scans/store.js";
import { createPrismaShareStore } from "../src/sharing/prisma-store.js";
import { MemoryShareStore, type ShareStore } from "../src/sharing/store.js";
import { generateShareId } from "../src/sharing/token.js";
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
let counter = 0;

interface ScanSeed {
  readonly status: "SUCCEEDED" | "FAILED" | "RUNNING";
  readonly grade?: ScanGrade;
  readonly score?: number;
  readonly createdAt: Date;
  readonly findings?: readonly FindingRecord[];
}

interface Fixture {
  readonly sites: SiteStore;
  readonly shares: ShareStore;
  newOwner(): Promise<string>;
  verify(siteId: string): Promise<void>;
  addScan(siteId: string, url: string, seed: ScanSeed): Promise<void>;
}

function memoryFixture(): Fixture {
  const sites = new MemorySiteStore();
  const scans = new MemoryScanStore(sites);
  return {
    sites,
    shares: new MemoryShareStore(sites, scans),
    newOwner: () => Promise.resolve(crypto.randomUUID()),
    verify: (siteId) => {
      sites.markVerified(siteId, new Date());
      return Promise.resolve();
    },
    async addScan(siteId, url, seed) {
      const owner = sites.all().find((s) => s.id === siteId)?.ownerId ?? "";
      const created = await scans.createScan(owner, siteId, "MANUAL", {
        maxActivePerUser: 100,
        activeWindowMs: 60_000,
      });
      if (created.kind !== "created") throw new Error(created.kind);
      scans.complete(created.scan.id, {
        status: seed.status,
        requestedUrl: url,
        createdAt: seed.createdAt,
        grade: seed.grade ?? null,
        score: seed.score ?? null,
        finishedAt: seed.status === "RUNNING" ? null : seed.createdAt,
        findings: seed.findings ?? [],
      });
    },
  };
}

function prismaFixture(): Fixture {
  return {
    sites: createPrismaSiteStore(prisma),
    shares: createPrismaShareStore(prisma),
    async newOwner() {
      counter += 1;
      const user = await prisma.user.create({
        data: { email: `shareowner${String(counter)}@example.test`, passwordHash: HASH },
      });
      return user.id;
    },
    async verify(siteId) {
      await prisma.site.update({ where: { id: siteId }, data: { verifiedAt: new Date() } });
    },
    async addScan(siteId, url, seed) {
      await prisma.scan.create({
        data: {
          siteId,
          status: seed.status,
          requestedUrl: url,
          createdAt: seed.createdAt,
          startedAt: seed.createdAt,
          grade: seed.grade ?? null,
          score: seed.score ?? null,
          finishedAt: seed.status === "RUNNING" ? null : seed.createdAt,
          error: seed.status === "FAILED" ? "The site did not respond in time." : null,
          findings: { create: (seed.findings ?? []).map((f) => ({ ...f })) },
        },
      });
    },
  };
}

async function newSite(fx: Fixture, ownerId: string): Promise<{ id: string; url: string }> {
  counter += 1;
  return fx.sites.createSite(
    {
      ownerId,
      name: `Share site ${String(counter)}`,
      url: `https://share${String(counter)}.example.test`,
      verificationToken: generateVerificationToken(),
      schedule: "NONE",
      firstPartyHosts: [],
    },
    100,
  );
}

function finding(check: string, position: number): FindingRecord {
  return {
    category: "HEADERS",
    check,
    status: "FAIL",
    detail: `${check} missing`,
    weight: 10,
    score: 0,
    recommendation: `Add ${check}`,
    position,
  };
}

describe.each([
  ["memory", memoryFixture],
  ["prisma", prismaFixture],
] as const)("ShareStore (%s)", (_name, makeFixture) => {
  // Built once the database is up (prisma is assigned in beforeAll).
  let fx: Fixture;
  beforeAll(() => {
    fx = makeFixture();
  });

  it("starts unshared and refuses to share an unverified site", async () => {
    const owner = await fx.newOwner();
    const site = await newSite(fx, owner);
    expect(await fx.shares.getShare(owner, site.id)).toEqual({
      shareId: null,
      sharedAt: null,
      verified: false,
    });
    const result = await fx.shares.setShare(
      owner,
      site.id,
      "enable",
      generateShareId(),
      new Date(),
    );
    expect(result).toEqual({ kind: "not_verified" });
    expect((await fx.shares.getShare(owner, site.id))?.shareId).toBeNull();
  });

  it("enables once and keeps the same link on repeat calls", async () => {
    const owner = await fx.newOwner();
    const site = await newSite(fx, owner);
    await fx.verify(site.id);
    const first = generateShareId();
    const at = new Date("2026-12-01T09:00:00.000Z");
    const enabled = await fx.shares.setShare(owner, site.id, "enable", first, at);
    expect(enabled).toEqual({
      kind: "ok",
      share: { shareId: first, sharedAt: at, verified: true },
    });
    const again = await fx.shares.setShare(owner, site.id, "enable", generateShareId(), new Date());
    expect(again).toEqual(enabled);
  });

  it("rotates only an existing link, and the old id stops resolving", async () => {
    const owner = await fx.newOwner();
    const site = await newSite(fx, owner);
    await fx.verify(site.id);
    expect(
      await fx.shares.setShare(owner, site.id, "rotate", generateShareId(), new Date()),
    ).toEqual({ kind: "not_shared" });
    const old = generateShareId();
    await fx.shares.setShare(owner, site.id, "enable", old, new Date());
    const next = generateShareId();
    const rotated = await fx.shares.setShare(owner, site.id, "rotate", next, new Date());
    expect(rotated.kind === "ok" && rotated.share.shareId).toBe(next);
    expect(await fx.shares.findPublicReport(old)).toBeNull();
    expect(await fx.shares.findPublicReport(next)).toEqual({ url: site.url, scan: null });
  });

  it("disables idempotently", async () => {
    const owner = await fx.newOwner();
    const site = await newSite(fx, owner);
    await fx.verify(site.id);
    const id = generateShareId();
    await fx.shares.setShare(owner, site.id, "enable", id, new Date());
    const off = { shareId: null, sharedAt: null, verified: true };
    expect(await fx.shares.disableShare(owner, site.id)).toEqual(off);
    expect(await fx.shares.disableShare(owner, site.id)).toEqual(off);
    expect(await fx.shares.findPublicReport(id)).toBeNull();
  });

  it("never lets another user read or change a site's sharing", async () => {
    const owner = await fx.newOwner();
    const intruder = await fx.newOwner();
    const site = await newSite(fx, owner);
    await fx.verify(site.id);
    const id = generateShareId();
    await fx.shares.setShare(owner, site.id, "enable", id, new Date());

    expect(await fx.shares.getShare(intruder, site.id)).toBeNull();
    for (const mode of ["enable", "rotate"] as const) {
      expect(
        await fx.shares.setShare(intruder, site.id, mode, generateShareId(), new Date()),
      ).toEqual({ kind: "site_not_found" });
    }
    expect(await fx.shares.disableShare(intruder, site.id)).toBeNull();
    expect((await fx.shares.getShare(owner, site.id))?.shareId).toBe(id);
    expect(await fx.shares.getShare(owner, MISSING_ID)).toBeNull();
  });

  it("serves the latest successful scan, ignoring newer failed or running ones", async () => {
    const owner = await fx.newOwner();
    const site = await newSite(fx, owner);
    await fx.verify(site.id);
    const id = generateShareId();
    await fx.shares.setShare(owner, site.id, "enable", id, new Date());
    const t = (minute: number) => new Date(Date.UTC(2026, 11, 1, 9, minute));
    await fx.addScan(site.id, site.url, {
      status: "SUCCEEDED",
      grade: "D",
      score: 45,
      createdAt: t(0),
    });
    await fx.addScan(site.id, site.url, {
      status: "SUCCEEDED",
      grade: "B",
      score: 82,
      createdAt: t(1),
      findings: [finding("X-Frame-Options", 1), finding("Content-Security-Policy", 0)],
    });
    await fx.addScan(site.id, site.url, { status: "FAILED", createdAt: t(2) });

    const report = await fx.shares.findPublicReport(id);
    expect(report?.url).toBe(site.url);
    expect(report?.scan).toMatchObject({ grade: "B", score: 82, createdAt: t(1) });
    expect(report?.scan?.findings.map((f) => f.check)).toEqual([
      "Content-Security-Policy",
      "X-Frame-Options",
    ]);
  });

  it("forgets a deleted site's link", async () => {
    const owner = await fx.newOwner();
    const site = await newSite(fx, owner);
    await fx.verify(site.id);
    const id = generateShareId();
    await fx.shares.setShare(owner, site.id, "enable", id, new Date());
    expect(await fx.sites.deleteSite(owner, site.id)).toBe(true);
    expect(await fx.shares.findPublicReport(id)).toBeNull();
  });

  it("returns null for ids that were never issued", async () => {
    expect(await fx.shares.findPublicReport(generateShareId())).toBeNull();
  });
});

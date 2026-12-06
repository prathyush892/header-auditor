import { MemoryScanStore, MemorySiteStore } from "@header-auditor/api";
import { beforeEach, describe, expect, it } from "vitest";

import { MemoryScanBridge } from "../src/bridge.js";

const OWNER = "00000000-0000-4000-8000-0000000000aa";
const LIMITS = { maxActivePerUser: 5, activeWindowMs: 60_000 };
const T0 = new Date("2026-12-05T12:00:00.000Z");
const later = (ms: number) => new Date(T0.getTime() + ms);

let scans: MemoryScanStore;
let bridge: MemoryScanBridge;
let scanId: string;

beforeEach(async () => {
  const sites = new MemorySiteStore();
  scans = new MemoryScanStore(sites);
  bridge = new MemoryScanBridge(scans);
  const site = await sites.createSite(
    {
      ownerId: OWNER,
      name: "mock",
      url: "http://127.0.0.1:3102",
      verificationToken: "t".repeat(32),
      schedule: "NONE",
      firstPartyHosts: [],
    },
    10,
  );
  const created = await scans.createScan(OWNER, site.id, "MANUAL", LIMITS);
  if (created.kind !== "created") throw new Error(`unexpected ${created.kind}`);
  scanId = created.scan.id;
});

const detail = () => scans.all().find((scan) => scan.id === scanId);

const SUCCESS = {
  finalUrl: "http://127.0.0.1:3102/",
  httpStatus: 200,
  score: 47,
  grade: "D" as const,
  engineVersion: "1.2.3",
  report: { headers: {} },
  findings: [
    {
      category: "HEADERS" as const,
      check: "Content-Security-Policy",
      status: "FAIL" as const,
      detail: "Header missing.",
      weight: 25,
      score: 0,
      recommendation: "Add one.",
      position: 0,
    },
  ],
};

describe("MemoryScanBridge", () => {
  it("claims a QUEUED scan once and marks it RUNNING", async () => {
    const claim = await bridge.claimScan(scanId, T0, later(-60_000));
    expect(claim).toMatchObject({ scanId, startedAt: T0, requestedUrl: "http://127.0.0.1:3102" });
    expect(detail()?.status).toBe("RUNNING");
    expect(await bridge.claimScan(scanId, later(1), later(-60_000))).toBeNull();
  });

  it("re-claims a RUNNING scan only once it is stale", async () => {
    await bridge.claimScan(scanId, T0, later(-60_000));
    expect(await bridge.claimScan(scanId, later(10), T0)).toBeNull();
    const again = await bridge.claimScan(scanId, later(10), later(1));
    expect(again?.startedAt).toEqual(later(10));
  });

  it("returns null for an unknown scan", async () => {
    expect(await bridge.claimScan("00000000-0000-4000-8000-000000000999", T0, T0)).toBeNull();
  });

  it("stores a success with its findings under the current lease", async () => {
    const claim = await bridge.claimScan(scanId, T0, later(-60_000));
    if (claim === null) throw new Error("not claimed");
    expect(await bridge.completeScan(claim, SUCCESS, later(500))).toBe(true);
    expect(detail()).toMatchObject({
      status: "SUCCEEDED",
      grade: "D",
      score: 47,
      finalUrl: SUCCESS.finalUrl,
      engineVersion: "1.2.3",
      finishedAt: later(500),
      findings: SUCCESS.findings,
    });
  });

  it("fences out a worker whose lease was taken over", async () => {
    const first = await bridge.claimScan(scanId, T0, later(-60_000));
    if (first === null) throw new Error("not claimed");
    const second = await bridge.claimScan(scanId, later(10), later(1));
    if (second === null) throw new Error("not re-claimed");
    expect(await bridge.completeScan(first, SUCCESS, later(20))).toBe(false);
    expect(await bridge.failScan(first, "late", later(20))).toBe(false);
    expect(await bridge.releaseScan(first)).toBe(false);
    expect(detail()?.status).toBe("RUNNING");
    expect(await bridge.failScan(second, "The site could not be reached.", later(30))).toBe(true);
    expect(detail()).toMatchObject({ status: "FAILED", error: "The site could not be reached." });
  });

  it("releases a claim back to QUEUED so a retry can take it", async () => {
    const claim = await bridge.claimScan(scanId, T0, later(-60_000));
    if (claim === null) throw new Error("not claimed");
    expect(await bridge.releaseScan(claim)).toBe(true);
    expect(detail()).toMatchObject({ status: "QUEUED", startedAt: null });
    expect(await bridge.claimScan(scanId, later(5), later(-60_000))).not.toBeNull();
  });

  it("abandons only active scans", async () => {
    expect(await bridge.abandonScan(scanId, "gave up", later(1))).toBe(true);
    expect(detail()).toMatchObject({ status: "FAILED", error: "gave up" });
    expect(await bridge.abandonScan(scanId, "again", later(2))).toBe(false);
    expect(await bridge.abandonScan("00000000-0000-4000-8000-000000000999", "x", T0)).toBe(false);
  });
});

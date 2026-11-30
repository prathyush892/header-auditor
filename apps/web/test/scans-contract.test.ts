/**
 * The scans part of the typed client against the real API (in-memory stores)
 * on 127.0.0.1. No scan touches the network: the queue only records job ids,
 * and the test plays the worker by completing scans with findings from the
 * real engine run over a fixed set of headers.
 */
import type { AddressInfo } from "node:net";

import {
  buildApp,
  createPasswordHasher,
  loadConfig,
  MemoryAuthStore,
  MemoryScanQueue,
  MemoryScanStore,
  MemorySiteStore,
} from "@header-auditor/api";
import { buildReport, HeaderMap, reportToJson, runAll } from "@header-auditor/core";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";

import { ApiError, type ApiClient, createApiClient, type Site } from "@/lib/api";
import { fixesFor, snippetsFor } from "@/lib/fix-snippets";
import { gradePoints, loadScanHistory, pickComparison } from "@/lib/history";
import { activeScan, countBySeverity, groupFindings, isScanActive } from "@/lib/report";
import { diffScans } from "@/lib/scan-diff";

import { browserLikeFetch } from "./helpers/browser";

const PASSWORD = "correct horse battery staple";
const MAX_ACTIVE = 2;

const siteStore = new MemorySiteStore();
const scanStore = new MemoryScanStore(siteStore);
const queue = new MemoryScanQueue();

let app: Awaited<ReturnType<typeof buildApp>>;
let baseUrl: string;

beforeAll(async () => {
  app = await buildApp({
    config: loadConfig({
      NODE_ENV: "test",
      LOG_LEVEL: "silent",
      AUTH_COOKIE_SECURE: "false",
      API_ALLOWED_ORIGINS: "http://localhost:3000",
      SCANS_MAX_ACTIVE_PER_USER: String(MAX_ACTIVE),
    }),
    auth: {
      store: new MemoryAuthStore(),
      hasher: createPasswordHasher({ memoryCost: 64, timeCost: 1, parallelism: 1 }),
      pruneIntervalMs: 0,
    },
    sites: { store: siteStore },
    scans: { store: scanStore, queue },
  });
  await app.listen({ host: "127.0.0.1", port: 0 });
  baseUrl = `http://127.0.0.1:${String((app.server.address() as AddressInfo).port)}`;
});

afterAll(async () => {
  await app.close();
});

beforeEach(() => {
  queue.failWith = undefined;
});

let counter = 0;
async function signedInClient(): Promise<ApiClient> {
  counter += 1;
  const api = createApiClient({ baseUrl, fetch: browserLikeFetch().fetch, timeoutMs: 5_000 });
  await api.register({ email: `scans${String(counter)}@example.com`, password: PASSWORD });
  return api;
}

async function newSite(api: ApiClient): Promise<Site> {
  counter += 1;
  return api.createSite({ name: "Shop", url: `https://shop${String(counter)}.example.com` });
}

/** What the worker stores for a site that sends `headers` (engine run, no network). */
function completeWithHeaders(scanId: string, url: string, headers: Record<string, string>) {
  const findings = runAll(new HeaderMap(headers), { isHttps: true });
  const report = buildReport(`${url}/`, 200, findings);
  const started = new Date();
  scanStore.complete(scanId, {
    status: "SUCCEEDED",
    finalUrl: report.url,
    httpStatus: 200,
    score: report.score,
    grade: report.grade,
    engineVersion: "0.0.0",
    startedAt: started,
    finishedAt: new Date(started.getTime() + 1_500),
    report: { headers: reportToJson(report) },
    findings: findings.map((f, position) => ({
      category: "HEADERS",
      check: f.check,
      status: f.status.toUpperCase() as "PASS" | "WARN" | "FAIL" | "INFO",
      detail: f.detail,
      weight: f.weight,
      score: f.score,
      recommendation: f.recommendation,
      position,
    })),
  });
  return report;
}

async function failure(promise: Promise<unknown>): Promise<ApiError> {
  const error = await promise.then(
    () => null,
    (caught: unknown) => caught,
  );
  expect(error).toBeInstanceOf(ApiError);
  return error as ApiError;
}

describe("scans ↔ API contract", () => {
  it("scan now → queued → in progress → finished report with fixes", async () => {
    const api = await signedInClient();
    const site = await newSite(api);
    await expect(api.listScans(site.id)).resolves.toEqual({ items: [], nextCursor: null });

    const queued = await api.startScan(site.id);
    expect(queued).toMatchObject({
      siteId: site.id,
      status: "queued",
      trigger: "manual",
      requestedUrl: site.url,
      grade: null,
    });
    expect(queue.jobs).toContain(queued.id);
    expect(isScanActive(queued)).toBe(true);

    // A second click while it runs: 409, and the history names the scan to follow.
    const busy = await failure(api.startScan(site.id));
    expect(busy).toMatchObject({ status: 409, code: "SCAN_IN_PROGRESS" });
    const history = await api.listScans(site.id, { limit: 5 });
    expect(activeScan(history.items)?.id).toBe(queued.id);

    const pending = await api.getScan(site.id, queued.id);
    expect(pending.findings).toEqual([]);

    // A site with only two good headers: most checks fail.
    const report = completeWithHeaders(queued.id, site.url, {
      "content-type": "text/html",
      "x-content-type-options": "nosniff",
      "referrer-policy": "no-referrer",
      server: "nginx/1.25.3",
    });
    const done = await api.getScan(site.id, queued.id);
    expect(done).toMatchObject({ status: "succeeded", grade: report.grade, score: report.score });
    expect(done.findings.map((f) => f.check)).toEqual(report.findings.map((f) => f.check));
    expect(activeScan((await api.listScans(site.id)).items)).toBeNull();

    const groups = groupFindings(done.findings);
    expect(groups[0]?.severity).toBe("high");
    expect(groups[0]?.findings.map((f) => f.check)).toEqual([
      "Content-Security-Policy",
      "Strict-Transport-Security",
      "Clickjacking protection",
    ]);
    const counts = countBySeverity(done.findings);
    expect(counts.passed).toBe(2);

    const fixes = fixesFor(done.findings);
    expect(fixes.map((f) => f.check)).toEqual([
      "Strict-Transport-Security",
      "Content-Security-Policy",
      "Clickjacking protection",
      "Permissions-Policy",
      "Cross-Origin-Opener-Policy",
      "Information disclosure",
    ]);
    const snippets = snippetsFor(fixes);
    expect(snippets?.nginx).toContain("server_tokens off;");
    expect(snippets?.nginx).not.toContain("nosniff");
  });

  it("a failed scan carries the worker's user-safe reason and no findings", async () => {
    const api = await signedInClient();
    const site = await newSite(api);
    const scan = await api.startScan(site.id);
    scanStore.complete(scan.id, {
      status: "FAILED",
      error: "The site did not respond in time.",
      finishedAt: new Date(),
    });
    await expect(api.getScan(site.id, scan.id)).resolves.toMatchObject({
      status: "failed",
      error: "The site did not respond in time.",
      grade: null,
      findings: [],
    });
  });

  it("someone else's site and scans are 404 for every call", async () => {
    const owner = await signedInClient();
    const site = await newSite(owner);
    const scan = await owner.startScan(site.id);
    const other = await signedInClient();

    expect(await failure(other.startScan(site.id))).toMatchObject({
      status: 404,
      code: "SITE_NOT_FOUND",
    });
    expect(await failure(other.listScans(site.id))).toMatchObject({ status: 404 });
    expect(await failure(other.getScan(site.id, scan.id))).toMatchObject({
      status: 404,
      code: "SCAN_NOT_FOUND",
    });
    // A scan id under the wrong site is the same 404, even for the owner.
    const second = await newSite(owner);
    expect(await failure(owner.getScan(second.id, scan.id))).toMatchObject({ status: 404 });
  });

  it("the per-user cap is a 429 the UI can explain", async () => {
    const api = await signedInClient();
    for (let i = 0; i < MAX_ACTIVE; i += 1) await api.startScan((await newSite(api)).id);
    const capped = await failure(api.startScan((await newSite(api)).id));
    expect(capped).toMatchObject({ status: 429, code: "SCAN_LIMIT_REACHED" });
  });

  it("a queue outage is a 503 and does not leave a phantom running scan", async () => {
    const api = await signedInClient();
    const site = await newSite(api);
    queue.failWith = new Error("redis down");
    expect(await failure(api.startScan(site.id))).toMatchObject({
      status: 503,
      code: "QUEUE_UNAVAILABLE",
    });
    const [failed] = (await api.listScans(site.id)).items;
    expect(failed?.status).toBe("failed");
    queue.failWith = undefined;
    await expect(api.startScan(site.id)).resolves.toMatchObject({ status: "queued" });
  });

  it("pages history with the API's cursor and rejects a tampered one", async () => {
    const api = await signedInClient();
    const site = await newSite(api);
    const ids: string[] = [];
    for (let i = 0; i < 3; i += 1) {
      const scan = await api.startScan(site.id);
      completeWithHeaders(scan.id, site.url, {});
      ids.push(scan.id);
    }
    const first = await api.listScans(site.id, { limit: 2 });
    expect(first.items).toHaveLength(2);
    expect(first.nextCursor).not.toBeNull();
    const second = await api.listScans(site.id, { limit: 2, cursor: first.nextCursor ?? "" });
    expect(second).toMatchObject({ nextCursor: null });
    // Scans created in the same millisecond tie-break on id, so compare as a set:
    // every scan exactly once across the two pages.
    const seen = [...first.items, ...second.items].map((s) => s.id);
    expect(seen.toSorted()).toEqual(ids.toSorted());

    const tampered = await failure(api.listScans(site.id, { cursor: "not-a-cursor" }));
    expect(tampered).toMatchObject({ status: 400, code: "VALIDATION_FAILED" });
  });

  it("history → chart points → diff of the latest two shows what got worse", async () => {
    const api = await signedInClient();
    const site = await newSite(api);
    const good = {
      "content-type": "text/html",
      "strict-transport-security": "max-age=31536000; includeSubDomains",
      "x-content-type-options": "nosniff",
      "referrer-policy": "no-referrer",
    };
    // Week 1: good. Week 2: someone dropped HSTS. Then a failed scan, which
    // must not show up on the chart or be picked for the comparison.
    const first = await api.startScan(site.id);
    completeWithHeaders(first.id, site.url, good);
    await new Promise((resolve) => setTimeout(resolve, 5));
    const second = await api.startScan(site.id);
    const withoutHsts = Object.fromEntries(
      Object.entries(good).filter(([name]) => name !== "strict-transport-security"),
    );
    completeWithHeaders(second.id, site.url, withoutHsts);
    await new Promise((resolve) => setTimeout(resolve, 5));
    queue.failWith = new Error("redis down");
    await failure(api.startScan(site.id));
    queue.failWith = undefined;

    const history = await loadScanHistory(api, site.id, { maxScans: 10 });
    expect(history.scans).toHaveLength(3);
    const points = gradePoints(history.scans);
    expect(points.map((p) => p.scanId)).toEqual([first.id, second.id]);

    const pair = pickComparison(points, {});
    expect(pair).toEqual({ from: first.id, to: second.id });
    const [a, b] = await Promise.all([
      api.getScan(site.id, first.id),
      api.getScan(site.id, second.id),
    ]);
    // Argument order doesn't matter: the diff is always older → newer.
    const diff = diffScans(b, a);
    expect(diff.from.id).toBe(first.id);
    expect(diff.worse.map((c) => c.check)).toEqual(["Strict-Transport-Security"]);
    expect(diff.worse[0]).toMatchObject({ pointsDelta: 20, before: { status: "pass" } });
    expect(diff.better).toEqual([]);
    expect(diff.scoreDelta).toBeLessThan(0);

    // Another user can't load either scan to diff it.
    const stranger = await signedInClient();
    expect(await failure(stranger.getScan(site.id, first.id))).toMatchObject({ status: 404 });
    expect(await failure(loadScanHistory(stranger, site.id))).toMatchObject({ status: 404 });
  });
});

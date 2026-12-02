/**
 * Public sharing through the typed client against the real API (in-memory
 * stores) on 127.0.0.1: turn sharing on, read the public report as an
 * anonymous visitor, fetch the badge, rotate, and turn it off. Scans are
 * completed in-process from the real engine over fixed headers; nothing
 * leaves the machine.
 */
import type { AddressInfo } from "node:net";

import {
  buildApp,
  createPasswordHasher,
  loadConfig,
  MemoryAuthStore,
  MemoryScanQueue,
  MemoryScanStore,
  MemoryShareStore,
  MemorySiteStore,
} from "@header-auditor/api";
import { HeaderMap, runAll, buildReport } from "@header-auditor/core";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { ApiError, type ApiClient, badgePath, createApiClient, type Site } from "@/lib/api";
import { countBySeverity, groupFindings } from "@/lib/report";
import { shareLinks } from "@/lib/share";

import { browserLikeFetch } from "./helpers/browser";

const PASSWORD = "correct horse battery staple";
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
    }),
    auth: {
      store: new MemoryAuthStore(),
      hasher: createPasswordHasher({ memoryCost: 64, timeCost: 1, parallelism: 1 }),
      pruneIntervalMs: 0,
    },
    sites: { store: siteStore },
    scans: { store: scanStore, queue },
    sharing: { store: new MemoryShareStore(siteStore, scanStore) },
  });
  await app.listen({ host: "127.0.0.1", port: 0 });
  baseUrl = `http://127.0.0.1:${String((app.server.address() as AddressInfo).port)}`;
});

afterAll(async () => {
  await app.close();
});

let counter = 0;
async function signedInClient(): Promise<ApiClient> {
  counter += 1;
  const api = createApiClient({ baseUrl, fetch: browserLikeFetch().fetch, timeoutMs: 5_000 });
  await api.register({ email: `share${String(counter)}@example.com`, password: PASSWORD });
  return api;
}

function anonymousClient(): ApiClient {
  return createApiClient({ baseUrl, fetch: browserLikeFetch().fetch, timeoutMs: 5_000 });
}

async function verifiedSite(api: ApiClient): Promise<Site> {
  counter += 1;
  const site = await api.createSite({
    name: "Internal codename",
    url: `https://shop${String(counter)}.example.com`,
  });
  siteStore.markVerified(site.id, new Date());
  return site;
}

async function scanWithHeaders(api: ApiClient, site: Site, headers: Record<string, string>) {
  const scan = await api.startScan(site.id);
  const findings = runAll(new HeaderMap(headers), { isHttps: true });
  const report = buildReport(`${site.url}/`, 200, findings);
  const at = new Date();
  scanStore.complete(scan.id, {
    status: "SUCCEEDED",
    finalUrl: report.url,
    httpStatus: 200,
    score: report.score,
    grade: report.grade,
    engineVersion: "0.0.0",
    startedAt: at,
    finishedAt: at,
    report: { internal: true },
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

describe("sharing ↔ API contract", () => {
  it("share → anonymous report and badge → rotate → stop sharing", async () => {
    const owner = await signedInClient();
    const site = await verifiedSite(owner);
    expect(await owner.getShare(site.id)).toMatchObject({ enabled: false, verified: true });

    const share = await owner.enableShare(site.id);
    const shareId = share.shareId ?? "";
    expect(share.enabled).toBe(true);
    const visitor = anonymousClient();
    await expect(visitor.getPublicReport(shareId)).resolves.toEqual({ url: site.url, scan: null });

    const engine = await scanWithHeaders(owner, site, {
      "content-type": "text/html",
      "x-content-type-options": "nosniff",
    });
    const report = await visitor.getPublicReport(shareId);
    expect(report.scan).toMatchObject({ grade: engine.grade, score: engine.score });
    // The same report helpers the dashboard uses work on the public shape.
    const findings = report.scan?.findings ?? [];
    expect(groupFindings(findings).flatMap((g) => g.findings)).toHaveLength(findings.length);
    expect(countBySeverity(findings).passed).toBeGreaterThan(0);

    const badge = await fetch(`${baseUrl}${badgePath(shareId)}`);
    expect(badge.status).toBe(200);
    expect(badge.headers.get("content-type")).toBe("image/svg+xml; charset=utf-8");
    expect(badge.headers.get("cross-origin-resource-policy")).toBe("cross-origin");
    expect(await badge.text()).toContain(`${engine.grade} (${String(engine.score)}/100)`);

    const links = shareLinks("http://localhost:3000", shareId);
    expect(links.badgeUrl.endsWith(badgePath(shareId))).toBe(true);

    const rotated = await owner.rotateShare(site.id);
    expect(rotated.shareId).not.toBe(shareId);
    expect(await failure(visitor.getPublicReport(shareId))).toMatchObject({
      status: 404,
      code: "REPORT_NOT_FOUND",
    });

    await owner.disableShare(site.id);
    expect(await owner.getShare(site.id)).toMatchObject({ enabled: false, shareId: null });
    expect(await failure(visitor.getPublicReport(rotated.shareId ?? ""))).toMatchObject({
      status: 404,
    });
    expect(await failure(owner.rotateShare(site.id))).toMatchObject({
      status: 409,
      code: "SHARING_DISABLED",
    });
  });

  it("refuses an unverified site and hides sharing from other users", async () => {
    const owner = await signedInClient();
    const site = await owner.createSite({ name: "New", url: "https://unverified.example.com" });
    expect(await failure(owner.enableShare(site.id))).toMatchObject({
      status: 409,
      code: "SITE_NOT_VERIFIED",
    });

    const shared = await verifiedSite(owner);
    await owner.enableShare(shared.id);
    const intruder = await signedInClient();
    for (const attempt of [
      intruder.getShare(shared.id),
      intruder.enableShare(shared.id),
      intruder.rotateShare(shared.id),
      intruder.disableShare(shared.id),
    ]) {
      expect(await failure(attempt)).toMatchObject({ status: 404, code: "SITE_NOT_FOUND" });
    }
    expect((await owner.getShare(shared.id)).enabled).toBe(true);
  });
});

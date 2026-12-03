// Local-development API for working on the dashboard without Postgres or Redis.
//
//   pnpm build && pnpm --filter @header-auditor/web dev:api
//
// Starts the real API (built `@header-auditor/api`) with in-memory auth and
// site stores on 127.0.0.1:3001. Everything is lost on restart. Refuses to
// run with NODE_ENV=production: this is not a deployment path.
//
// Domain verification (POST /sites/:id/verify):
//   DEV_API_VERIFICATION=dns     (default) real TXT lookups, like production
//   DEV_API_VERIFICATION=accept  every check passes, to try the verified UI
//                                for a domain you can't edit. Dev only.
//
// Scans (POST /sites/:id/scans) never leave the machine: a stand-in worker
// runs the real header checks from @header-auditor/core over canned headers.
// The site's host name picks the canned response:
//   good.<anything>   every recommended header (grade A)
//   fail.<anything>   the scan fails with "The site did not respond in time."
//   mixed.<anything>  alternates good / typical on each scan, so the grade
//                     history chart and the compare page have changes to show
//   anything else     a typical half-configured site
//
// Public share links (roadmap step 22) use an in-memory share store too:
// verify a site, turn on "Share report", and open the link in a private window.
//
// Alert rules (roadmap step 23) are kept in memory: /sites/:id/alerts works,
// but dev-api has no worker, so nothing is ever delivered.
import { buildReport, HeaderMap, reportToJson, runAll } from "@header-auditor/core";
import {
  createVerifierFromConfig,
  MemoryAlertStore,
  MemoryAuthStore,
  MemoryScanStore,
  MemoryShareStore,
  MemorySiteStore,
  start,
  verificationRecord,
} from "@header-auditor/api";

if (process.env.NODE_ENV === "production") {
  process.stderr.write("dev-api: refusing to start with NODE_ENV=production\n");
  process.exit(1);
}

const mode = process.env.DEV_API_VERIFICATION ?? "dns";
if (mode !== "dns" && mode !== "accept") {
  process.stderr.write(`dev-api: DEV_API_VERIFICATION must be "dns" or "accept", got ${mode}\n`);
  process.exit(1);
}

/** @type {import("@header-auditor/api").DomainVerifier} */
const verifier =
  mode === "accept"
    ? {
        verify(siteUrl, token) {
          return Promise.resolve({
            status: "VERIFIED",
            record: verificationRecord(siteUrl, token),
          });
        },
      }
    : createVerifierFromConfig({
        attemptsPerWindow: 10,
        windowMs: 600_000,
        dnsServers: undefined,
        dnsTimeoutMs: 3_000,
      });
if (mode === "accept") {
  process.stderr.write("dev-api: DEV_API_VERIFICATION=accept, every domain check passes\n");
}

/** @type {Record<string, Record<string, string>>} */
const CANNED_HEADERS = {
  good: {
    "content-type": "text/html",
    "strict-transport-security": "max-age=63072000; includeSubDomains",
    "content-security-policy":
      "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
    "x-frame-options": "DENY",
    "x-content-type-options": "nosniff",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "camera=(), microphone=(), geolocation=()",
    "cross-origin-opener-policy": "same-origin",
  },
  typical: {
    "content-type": "text/html",
    "strict-transport-security": "max-age=86400",
    "x-content-type-options": "nosniff",
    server: "nginx/1.25.3",
    "x-powered-by": "Express",
    "set-cookie": "session=abc123; Path=/; HttpOnly",
  },
};

const siteStore = new MemorySiteStore();
const scanStore = new MemoryScanStore(siteStore);

/** @param {number} ms */
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** Scans run so far per site, for the alternating `mixed.*` sites. */
const scansPerSite = new Map();

/** @param {string} host @param {string} siteId */
function cannedHeadersFor(host, siteId) {
  if (host.startsWith("good.")) return CANNED_HEADERS.good;
  if (host.startsWith("mixed.")) {
    const n = scansPerSite.get(siteId) ?? 0;
    scansPerSite.set(siteId, n + 1);
    return n % 2 === 0 ? CANNED_HEADERS.typical : CANNED_HEADERS.good;
  }
  return CANNED_HEADERS.typical;
}

/** What apps/worker would store, minus the network. @param {string} scanId */
async function runCannedScan(scanId) {
  const scan = scanStore.all().find((s) => s.id === scanId);
  if (scan === undefined) return;
  const host = new URL(scan.requestedUrl).hostname;
  await sleep(1_000);
  scanStore.complete(scanId, { status: "RUNNING", startedAt: new Date() });
  await sleep(2_000);
  if (host.startsWith("fail.")) {
    scanStore.complete(scanId, {
      status: "FAILED",
      error: "The site did not respond in time.",
      finishedAt: new Date(),
    });
    return;
  }
  const headers = cannedHeadersFor(host, scan.siteId);
  const findings = runAll(new HeaderMap(headers), { isHttps: true });
  const report = buildReport(`${scan.requestedUrl}/`, 200, findings);
  scanStore.complete(scanId, {
    status: "SUCCEEDED",
    finalUrl: report.url,
    httpStatus: 200,
    score: report.score,
    grade: report.grade,
    engineVersion: "dev-canned",
    finishedAt: new Date(),
    report: { headers: reportToJson(report) },
    findings: findings.map((f, position) => ({
      category: "HEADERS",
      check: f.check,
      status: f.status.toUpperCase(),
      detail: f.detail,
      weight: f.weight,
      score: f.score,
      recommendation: f.recommendation,
      position,
    })),
  });
}

/** @type {import("@header-auditor/api").ScanQueue} */
const cannedQueue = {
  enqueue(scanId) {
    runCannedScan(scanId).catch((error) => {
      process.stderr.write(`dev-api: canned scan failed: ${String(error)}\n`);
    });
    return Promise.resolve();
  },
};

await start({
  env: {
    ...process.env,
    NODE_ENV: "development",
    API_HOST: "127.0.0.1",
    API_PORT: process.env.API_PORT ?? "3001",
    // Plain http on localhost: browsers drop Secure cookies there.
    AUTH_COOKIE_SECURE: "false",
    // The dashboard's one canonical origin: open http://localhost:3000, not 127.0.0.1.
    API_ALLOWED_ORIGINS: process.env.API_ALLOWED_ORIGINS ?? "http://localhost:3000",
  },
  auth: { store: new MemoryAuthStore() },
  sites: { store: siteStore, verification: { verifier } },
  scans: { store: scanStore, queue: cannedQueue },
  sharing: { store: new MemoryShareStore(siteStore, scanStore) },
  alerts: { store: new MemoryAlertStore(siteStore) },
});

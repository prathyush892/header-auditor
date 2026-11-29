/**
 * The sites part of the typed client against the real API (in-memory stores)
 * on 127.0.0.1. DNS is a fixture: the verifier is the API's real one, fed by
 * an in-memory resolver, so no query ever leaves the machine.
 */
import type { AddressInfo } from "node:net";

import {
  buildApp,
  createDomainVerifier,
  createPasswordHasher,
  type DomainVerifier,
  loadConfig,
  MemoryAuthStore,
  MemorySiteStore,
  verificationRecord,
} from "@header-auditor/api";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { ApiError, type ApiClient, createApiClient } from "@/lib/api";
import { createSiteErrorMessages, prepareNewSite, scheduleErrorMessage } from "@/lib/sites";
import { verifyFailure } from "@/lib/verification";

import { browserLikeFetch } from "./helpers/browser";

const PASSWORD = "correct horse battery staple";
/** Hosts whose lookups "fail" (SERVFAIL), to check the 503 path end to end. */
const DNS_DOWN_HOST = "dns-down.example.com";

/** TXT records by name; tests publish into it like an owner editing their zone. */
const zone = new Map<string, string[]>();
type Resolver = Parameters<typeof createDomainVerifier>[0];
const resolver: Resolver = {
  txt: (name) => Promise.resolve(zone.get(name.toLowerCase()) ?? []),
  caa: () => Promise.resolve([]),
};
const dnsVerifier = createDomainVerifier(resolver);
const verifier: DomainVerifier = {
  verify(siteUrl, token) {
    if (new URL(siteUrl).hostname === DNS_DOWN_HOST) {
      return Promise.resolve({
        status: "DNS_ERROR",
        code: "SERVFAIL",
        record: verificationRecord(siteUrl, token),
      });
    }
    return dnsVerifier.verify(siteUrl, token);
  },
};

let app: Awaited<ReturnType<typeof buildApp>>;
let baseUrl: string;

beforeAll(async () => {
  app = await buildApp({
    config: loadConfig({
      NODE_ENV: "test",
      LOG_LEVEL: "silent",
      AUTH_COOKIE_SECURE: "false",
      API_ALLOWED_ORIGINS: "http://localhost:3000",
      SITES_MAX_PER_USER: "5",
    }),
    auth: {
      store: new MemoryAuthStore(),
      hasher: createPasswordHasher({ memoryCost: 64, timeCost: 1, parallelism: 1 }),
      pruneIntervalMs: 0,
    },
    sites: { store: new MemorySiteStore(), verification: { verifier } },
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
  await api.register({ email: `sites${String(counter)}@example.com`, password: PASSWORD });
  return api;
}

/** What the add-site form would send for this input. */
function formRequest(url: string, name = "") {
  const { request } = prepareNewSite({ name, url });
  if (request === undefined) throw new Error(`form would reject ${url}`);
  return request;
}

async function failure(promise: Promise<unknown>): Promise<ApiError> {
  const error = await promise.then(
    () => null,
    (caught: unknown) => caught,
  );
  expect(error).toBeInstanceOf(ApiError);
  return error as ApiError;
}

describe("sites ↔ API contract", () => {
  it("add → list → verify (missing, mismatch, ok) → schedule → delete", async () => {
    const api = await signedInClient();
    await expect(api.listSites()).resolves.toEqual({ items: [], nextCursor: null });

    const site = await api.createSite(formRequest("Shop.Example.com/cart"));
    expect(site).toMatchObject({
      name: "shop.example.com",
      url: "https://shop.example.com",
      schedule: "none",
      verified: false,
      verificationRecord: { name: "_header-auditor-challenge.shop.example.com", type: "TXT" },
    });
    const record = site.verificationRecord;
    if (record === null) throw new Error("expected a verification record");
    expect(record.value).toBe(`header-auditor-verification=${site.verificationToken}`);

    const listed = await api.listSites();
    expect(listed.items.map((s) => s.id)).toEqual([site.id]);
    await expect(api.getSite(site.id)).resolves.toEqual(site);

    // Scheduling before verification is refused, and the UI explains why.
    const early = await failure(api.updateSite(site.id, { schedule: "daily" }));
    expect(early.code).toBe("SITE_NOT_VERIFIED");
    expect(scheduleErrorMessage(early)).toMatch(/Verify this domain/);

    expect(verifyFailure(await failure(api.verifySite(site.id))).kind).toBe("missing");

    zone.set(record.name, ["v=spf1 -all", "header-auditor-verification=" + "0".repeat(64)]);
    expect(verifyFailure(await failure(api.verifySite(site.id))).kind).toBe("mismatch");

    // Providers sometimes pad the value; the API forgives surrounding spaces.
    zone.set(record.name, [`  ${record.value} `]);
    const verified = await api.verifySite(site.id);
    expect(verified.verified).toBe(true);
    expect(verified.verifiedAt).not.toBeNull();

    const scheduled = await api.updateSite(site.id, { schedule: "weekly" });
    expect(scheduled.schedule).toBe("weekly");
    expect(scheduled.nextScanAt).not.toBeNull();

    await api.deleteSite(site.id);
    expect((await failure(api.getSite(site.id))).status).toBe(404);
  });

  it("a DNS outage comes through as retry-later", async () => {
    const api = await signedInClient();
    const site = await api.createSite(formRequest(DNS_DOWN_HOST));
    const error = await failure(api.verifySite(site.id));
    expect(error.status).toBe(503);
    expect(verifyFailure(error).kind).toBe("retry-later");
  });

  it("another user's site is a plain 404, for reads and writes", async () => {
    const owner = await signedInClient();
    const site = await owner.createSite(formRequest("private.example.com"));
    const other = await signedInClient();

    await expect(other.listSites()).resolves.toEqual({ items: [], nextCursor: null });
    for (const attempt of [
      () => other.getSite(site.id),
      () => other.verifySite(site.id),
      () => other.updateSite(site.id, { name: "mine now" }),
      () => other.deleteSite(site.id),
    ]) {
      const error = await failure(attempt());
      expect([error.status, error.code]).toEqual([404, "SITE_NOT_FOUND"]);
    }
    await expect(owner.getSite(site.id)).resolves.toMatchObject({ name: "private.example.com" });
  });

  it("maps duplicate, invalid and over-quota errors onto the form", async () => {
    const api = await signedInClient();
    await api.createSite(formRequest("dup.example.com"));
    const duplicate = await failure(api.createSite(formRequest("https://DUP.example.com/")));
    expect(createSiteErrorMessages(duplicate)).toEqual({ url: "You've already added this site." });

    // Passes the form's light check but not the API's SSRF-related rules.
    const ip = await failure(api.createSite(formRequest("http://10.0.0.1")));
    expect(createSiteErrorMessages(ip).url).toMatch(/not an IP address/);
    const reserved = await failure(api.createSite(formRequest("router.internal")));
    expect(createSiteErrorMessages(reserved).url).toMatch(/public domain name/);

    for (let n = 2; n <= 5; n += 1) {
      await api.createSite(formRequest(`q${String(n)}.example.com`));
    }
    const full = await failure(api.createSite(formRequest("q6.example.com")));
    expect(full.code).toBe("SITE_LIMIT_REACHED");
    expect(createSiteErrorMessages(full)._form).toMatch(/at most 5 sites.*Remove a site/);
  });

  it("pages through the list with the API's cursor", async () => {
    const api = await signedInClient();
    const created = [];
    for (let n = 1; n <= 3; n += 1) {
      created.push(await api.createSite(formRequest(`page${String(n)}.example.com`)));
    }
    const first = await api.listSites({ limit: 2 });
    expect(first.items).toHaveLength(2);
    expect(first.nextCursor).not.toBeNull();
    const second = await api.listSites({ limit: 2, cursor: first.nextCursor ?? "" });
    expect(second.nextCursor).toBeNull();
    const ids = [...first.items, ...second.items].map((s) => s.id);
    expect(new Set(ids).size).toBe(3);
    expect(ids.sort()).toEqual(created.map((s) => s.id).sort());
  });

  it("a tampered cursor is a validation error, not a crash", async () => {
    const api = await signedInClient();
    const error = await failure(api.listSites({ cursor: "not-a-real-cursor" }));
    expect([error.status, error.code]).toEqual([400, "VALIDATION_FAILED"]);
  });
});

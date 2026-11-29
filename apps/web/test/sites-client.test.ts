import { describe, expect, it, vi } from "vitest";

import {
  ApiError,
  ApiResponseError,
  createApiClient,
  CSRF_HEADER,
  isSiteId,
  type Site,
  sitesListPath,
} from "@/lib/api";

const SITE_ID = "0b9f4c8e-3f7a-4c2e-9a1d-5e6f7a8b9c0d";
const TOKEN = "a".repeat(64);
const SITE: Site = {
  id: SITE_ID,
  name: "Marketing",
  url: "https://www.example.com",
  schedule: "none",
  nextScanAt: null,
  firstPartyHosts: [],
  verified: false,
  verifiedAt: null,
  verificationToken: TOKEN,
  verificationRecord: {
    name: "_header-auditor-challenge.www.example.com",
    type: "TXT",
    value: `header-auditor-verification=${TOKEN}`,
  },
  createdAt: "2026-11-28T10:00:00.000Z",
  updatedAt: "2026-11-28T10:00:00.000Z",
};
const SESSION = {
  user: { id: "u1", email: "ada@example.com", createdAt: "2026-11-27T10:00:00.000Z" },
  csrfToken: "csrf-1",
  expiresAt: "2026-12-04T10:00:00.000Z",
};

interface Call {
  readonly url: string;
  readonly init: RequestInit;
  readonly headers: Headers;
}

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function errorJson(status: number, code: string, message = `${code} message`) {
  return json(status, { error: { code, message, requestId: "req-1" } });
}

function fakeFetch(...responses: Response[]) {
  const calls: Call[] = [];
  const fn = vi.fn((input: RequestInfo | URL, init: RequestInit = {}) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    calls.push({ url, init, headers: new Headers(init.headers) });
    const next = responses.shift();
    return next === undefined
      ? Promise.reject(new Error("unexpected fetch"))
      : Promise.resolve(next);
  });
  return { fetch: fn as unknown as typeof fetch, calls };
}

async function signedIn(...responses: Response[]) {
  const fake = fakeFetch(json(200, SESSION), ...responses);
  const api = createApiClient({ baseUrl: "/api", fetch: fake.fetch });
  await api.login({ email: "ada@example.com", password: "correct horse battery staple" });
  fake.calls.length = 0;
  return { api, calls: fake.calls };
}

function bodyOf(call: Call | undefined): unknown {
  const body = call?.init.body;
  if (typeof body !== "string") throw new Error("expected a JSON string body");
  return JSON.parse(body);
}

describe("isSiteId", () => {
  it.each([SITE_ID, SITE_ID.toUpperCase()])("accepts %s", (id) => {
    expect(isSiteId(id)).toBe(true);
  });

  it.each([
    "",
    "abc",
    `${SITE_ID}/verify`,
    "../auth/logout",
    `${SITE_ID} `,
    "0b9f4c8e3f7a4c2e9a1d5e6f7a8b9c0d",
  ])("rejects %j", (id) => {
    expect(isSiteId(id)).toBe(false);
  });
});

describe("sitesListPath", () => {
  it("has no query by default", () => {
    expect(sitesListPath()).toBe("/sites");
  });

  it("percent-encodes the cursor", () => {
    expect(sitesListPath({ limit: 5, cursor: "a+b/c=&d" })).toBe(
      "/sites?limit=5&cursor=a%2Bb%2Fc%3D%26d",
    );
  });

  it.each([0, 101, 1.5, Number.NaN])("rejects limit %s", (limit) => {
    expect(() => sitesListPath({ limit })).toThrow(RangeError);
  });

  it("rejects an empty cursor", () => {
    expect(() => sitesListPath({ cursor: "" })).toThrow(TypeError);
  });
});

describe("site methods", () => {
  it("lists sites with GET and no CSRF header", async () => {
    const { api, calls } = await signedIn(json(200, { items: [SITE], nextCursor: "next-1" }));
    const page = await api.listSites({ limit: 20 });
    expect(page.items[0]?.id).toBe(SITE_ID);
    expect(page.nextCursor).toBe("next-1");
    expect(calls[0]?.url).toBe("/api/sites?limit=20");
    expect(calls[0]?.init.method).toBe("GET");
    expect(calls[0]?.headers.has(CSRF_HEADER)).toBe(false);
  });

  it("creates a site sending only name and url, with the CSRF token", async () => {
    const { api, calls } = await signedIn(json(201, SITE));
    const extra = { name: "Marketing", url: "https://www.example.com", schedule: "daily" };
    const site = await api.createSite(extra);
    expect(site.id).toBe(SITE_ID);
    expect(calls[0]?.url).toBe("/api/sites");
    expect(calls[0]?.init.method).toBe("POST");
    expect(calls[0]?.headers.get(CSRF_HEADER)).toBe("csrf-1");
    expect(bodyOf(calls[0])).toEqual({ name: "Marketing", url: "https://www.example.com" });
  });

  it("gets, verifies and deletes by id (lower-cased)", async () => {
    const { api, calls } = await signedIn(
      json(200, SITE),
      json(200, { ...SITE, verified: true, verifiedAt: "2026-11-28T11:00:00.000Z" }),
      new Response(null, { status: 204 }),
    );
    await api.getSite(SITE_ID.toUpperCase());
    const verified = await api.verifySite(SITE_ID);
    await expect(api.deleteSite(SITE_ID)).resolves.toBeUndefined();
    expect(verified.verified).toBe(true);
    expect(calls.map((c) => [c.init.method, c.url])).toEqual([
      ["GET", `/api/sites/${SITE_ID}`],
      ["POST", `/api/sites/${SITE_ID}/verify`],
      ["DELETE", `/api/sites/${SITE_ID}`],
    ]);
    expect(calls[1]?.headers.get(CSRF_HEADER)).toBe("csrf-1");
    expect(calls[2]?.headers.get(CSRF_HEADER)).toBe("csrf-1");
  });

  it("updates only the given fields with PATCH", async () => {
    const { api, calls } = await signedIn(json(200, { ...SITE, schedule: "weekly" }));
    const site = await api.updateSite(SITE_ID, { schedule: "weekly" });
    expect(site.schedule).toBe("weekly");
    expect(calls[0]?.init.method).toBe("PATCH");
    expect(bodyOf(calls[0])).toEqual({ schedule: "weekly" });
  });

  it("rejects an update with nothing to change, without a request", async () => {
    const { api, calls } = await signedIn();
    await expect(api.updateSite(SITE_ID, {})).rejects.toThrow(TypeError);
    expect(calls).toHaveLength(0);
  });

  it.each(["../auth/logout-all", "abc", `${SITE_ID}?x=1`])(
    "rejects the malformed id %j without a request (no path traversal)",
    async (id) => {
      const { api, calls } = await signedIn();
      await expect(api.getSite(id)).rejects.toThrow(TypeError);
      await expect(api.deleteSite(id)).rejects.toThrow(TypeError);
      await expect(api.verifySite(id)).rejects.toThrow(TypeError);
      expect(calls).toHaveLength(0);
    },
  );

  it("surfaces API errors with their code", async () => {
    const { api } = await signedIn(errorJson(422, "VERIFICATION_RECORD_MISSING"));
    const error = await api.verifySite(SITE_ID).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(ApiError);
    expect((error as ApiError).code).toBe("VERIFICATION_RECORD_MISSING");
    expect((error as ApiError).status).toBe(422);
  });

  it.each([
    ["a non-http url", { ...SITE, url: "javascript:alert(1)" }],
    ["an unknown schedule", { ...SITE, schedule: "hourly" }],
    [
      "a record of another type",
      { ...SITE, verificationRecord: { ...SITE.verificationRecord, type: "A" } },
    ],
    ["a missing field", { ...SITE, verified: undefined }],
  ])("rejects a site with %s", async (_label, body) => {
    const { api } = await signedIn(json(200, body));
    await expect(api.getSite(SITE_ID)).rejects.toBeInstanceOf(ApiResponseError);
  });

  it("accepts a site that can't be verified over DNS (record null)", async () => {
    const { api } = await signedIn(
      json(200, { ...SITE, url: "http://127.0.0.1:8080", verificationRecord: null }),
    );
    await expect(api.getSite(SITE_ID)).resolves.toMatchObject({ verificationRecord: null });
  });
});

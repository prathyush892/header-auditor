import { describe, expect, it, vi } from "vitest";

import {
  ApiError,
  ApiResponseError,
  createApiClient,
  CSRF_HEADER,
  type Scan,
  type ScanDetail,
  scanPath,
  scansListPath,
} from "@/lib/api";

const SITE_ID = "0b9f4c8e-3f7a-4c2e-9a1d-5e6f7a8b9c0d";
const SCAN_ID = "7c1d2e3f-4a5b-4c6d-8e9f-0a1b2c3d4e5f";
const SESSION = {
  user: { id: "u1", email: "ada@example.com", createdAt: "2026-11-27T10:00:00.000Z" },
  csrfToken: "csrf-1",
  expiresAt: "2026-12-04T10:00:00.000Z",
};
const QUEUED: Scan = {
  id: SCAN_ID,
  siteId: SITE_ID,
  status: "queued",
  trigger: "manual",
  requestedUrl: "https://www.example.com",
  finalUrl: null,
  httpStatus: null,
  score: null,
  grade: null,
  engineVersion: null,
  error: null,
  createdAt: "2026-11-29T10:00:00.000Z",
  startedAt: null,
  finishedAt: null,
};
const DONE: ScanDetail = {
  ...QUEUED,
  status: "succeeded",
  finalUrl: "https://www.example.com/",
  httpStatus: 200,
  score: 62,
  grade: "C",
  engineVersion: "0.0.0",
  startedAt: "2026-11-29T10:00:01.000Z",
  finishedAt: "2026-11-29T10:00:04.000Z",
  report: { anything: ["the client treats this as opaque"] },
  findings: [
    {
      category: "headers",
      check: "Strict-Transport-Security",
      status: "fail",
      detail: "Header missing.",
      weight: 20,
      score: 0,
      recommendation: "Add it.",
    },
  ],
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

function errorJson(status: number, code: string) {
  return json(status, { error: { code, message: `${code} message`, requestId: "req-1" } });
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

describe("scan paths", () => {
  it("builds history paths with limit and an encoded cursor", () => {
    expect(scansListPath(SITE_ID)).toBe(`/sites/${SITE_ID}/scans`);
    expect(scansListPath(SITE_ID, { limit: 10, cursor: "a+b/c=" })).toBe(
      `/sites/${SITE_ID}/scans?limit=10&cursor=a%2Bb%2Fc%3D`,
    );
  });

  it("lower-cases ids and rejects anything that isn't a UUID", () => {
    expect(scanPath(SITE_ID.toUpperCase(), SCAN_ID.toUpperCase())).toBe(
      `/sites/${SITE_ID}/scans/${SCAN_ID}`,
    );
    expect(() => scanPath(SITE_ID, "../../auth/logout")).toThrow(TypeError);
    expect(() => scanPath("..", SCAN_ID)).toThrow(TypeError);
    expect(() => scansListPath("x")).toThrow(TypeError);
    expect(() => scansListPath(SITE_ID, { limit: 0 })).toThrow(RangeError);
    expect(() => scansListPath(SITE_ID, { limit: 101 })).toThrow(RangeError);
    expect(() => scansListPath(SITE_ID, { cursor: "" })).toThrow(TypeError);
  });
});

describe("startScan", () => {
  it("POSTs with no body and the CSRF token, and returns the queued scan", async () => {
    const { api, calls } = await signedIn(json(202, QUEUED));
    await expect(api.startScan(SITE_ID)).resolves.toEqual(QUEUED);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe(`/api/sites/${SITE_ID}/scans`);
    expect(calls[0]?.init.method).toBe("POST");
    expect(calls[0]?.init.body).toBeUndefined();
    expect(calls[0]?.headers.get("content-type")).toBeNull();
    expect(calls[0]?.headers.get(CSRF_HEADER)).toBe("csrf-1");
  });

  it.each([
    [409, "SCAN_IN_PROGRESS"],
    [429, "SCAN_LIMIT_REACHED"],
    [503, "QUEUE_UNAVAILABLE"],
  ])("surfaces %i %s as ApiError", async (status, code) => {
    const { api } = await signedIn(errorJson(status, code));
    await expect(api.startScan(SITE_ID)).rejects.toMatchObject({ status, code });
  });

  it("rejects a malformed site id without sending anything", async () => {
    const { api, calls } = await signedIn();
    await expect(api.startScan("../auth/logout-all")).rejects.toBeInstanceOf(TypeError);
    expect(calls).toHaveLength(0);
  });
});

describe("listScans", () => {
  it("GETs a page without the CSRF header", async () => {
    const page = { items: [QUEUED], nextCursor: "next" };
    const { api, calls } = await signedIn(json(200, page));
    await expect(api.listScans(SITE_ID, { limit: 5 })).resolves.toEqual(page);
    expect(calls[0]?.url).toBe(`/api/sites/${SITE_ID}/scans?limit=5`);
    expect(calls[0]?.init.method).toBe("GET");
    expect(calls[0]?.headers.get(CSRF_HEADER)).toBeNull();
  });

  it("rejects a bad limit before any request", async () => {
    const { api, calls } = await signedIn();
    await expect(api.listScans(SITE_ID, { limit: 1.5 })).rejects.toBeInstanceOf(RangeError);
    expect(calls).toHaveLength(0);
  });

  it("maps a 404 to ApiError (someone else's site looks the same as none)", async () => {
    const { api } = await signedIn(errorJson(404, "SITE_NOT_FOUND"));
    await expect(api.listScans(SITE_ID)).rejects.toBeInstanceOf(ApiError);
  });
});

describe("getScan", () => {
  it("returns the detail with findings", async () => {
    const { api, calls } = await signedIn(json(200, DONE));
    await expect(api.getScan(SITE_ID, SCAN_ID)).resolves.toEqual(DONE);
    expect(calls[0]?.url).toBe(`/api/sites/${SITE_ID}/scans/${SCAN_ID}`);
  });

  it("never sends a request for a scan id that could escape the path", async () => {
    const { api, calls } = await signedIn();
    for (const bad of ["../verify", "%2e%2e", `${SCAN_ID}?x=1`, `${SCAN_ID}/..`, ""]) {
      await expect(api.getScan(SITE_ID, bad)).rejects.toBeInstanceOf(TypeError);
    }
    expect(calls).toHaveLength(0);
  });

  const finding = DONE.findings[0];
  it.each([
    ["an unknown grade", { ...DONE, grade: "E" }],
    ["a score above 100", { ...DONE, score: 101 }],
    ["an unknown status", { ...DONE, status: "cancelled" }],
    ["a non-http finalUrl", { ...DONE, finalUrl: "javascript:alert(1)" }],
    ["a finding scoring above its weight", { ...DONE, findings: [{ ...finding, score: 21 }] }],
    ["an unknown category", { ...DONE, findings: [{ ...finding, category: "cookies" }] }],
    ["an unknown finding status", { ...DONE, findings: [{ ...finding, status: "error" }] }],
    ["missing findings", { ...QUEUED }],
  ])("rejects %s with ApiResponseError", async (_label, body) => {
    const { api } = await signedIn(json(200, body));
    await expect(api.getScan(SITE_ID, SCAN_ID)).rejects.toBeInstanceOf(ApiResponseError);
  });
});

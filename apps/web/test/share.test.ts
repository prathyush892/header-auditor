import { describe, expect, it, vi } from "vitest";

import {
  ApiError,
  badgePath,
  createApiClient,
  CSRF_HEADER,
  isShareId,
  publicReportPath,
  publicReportSchema,
  shareSchema,
} from "@/lib/api";
import {
  normalizeOrigin,
  PUBLIC_REPORT_PREFIX,
  publicReportHref,
  shareErrorMessage,
  shareLinks,
} from "@/lib/share";

const SHARE_ID = "AbcdefghijklmnopqrstuvwxyzABCDEFGHIJ-_01234";
const SITE_ID = "0b9f4c8e-3f7a-4c2e-9a1d-5e6f7a8b9c0d";
const SESSION = {
  user: { id: "u1", email: "ada@example.com", createdAt: "2026-11-27T10:00:00.000Z" },
  csrfToken: "csrf-1",
  expiresAt: "2026-12-04T10:00:00.000Z",
};
const SHARE = {
  enabled: true,
  shareId: SHARE_ID,
  sharedAt: "2026-12-01T10:00:00.000Z",
  verified: true,
};

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function fakeFetch(...responses: Response[]) {
  const calls: { url: string; method: string; headers: Headers }[] = [];
  const fn = vi.fn((input: RequestInfo | URL, init: RequestInit = {}) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    calls.push({ url, method: init.method ?? "GET", headers: new Headers(init.headers) });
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

describe("share ids and paths", () => {
  it("accepts exactly 43 base64url characters", () => {
    expect(isShareId(SHARE_ID)).toBe(true);
    for (const bad of [
      "",
      SHARE_ID.slice(1),
      `${SHARE_ID}A`,
      `${SHARE_ID.slice(1)}=`,
      `${SHARE_ID.slice(1)}/`,
      `../${SHARE_ID.slice(3)}`,
      SITE_ID,
    ]) {
      expect(isShareId(bad), bad).toBe(false);
    }
  });

  it("builds API paths only from valid ids", () => {
    expect(publicReportPath(SHARE_ID)).toBe(`/public/reports/${SHARE_ID}`);
    expect(badgePath(SHARE_ID)).toBe(`/public/badges/${SHARE_ID}.svg`);
    expect(() => publicReportPath("../../sites")).toThrow(TypeError);
    expect(() => badgePath("x")).toThrow(TypeError);
  });
});

describe("shareLinks", () => {
  it("builds the report link, badge and embed snippets on the dashboard's origin", () => {
    const links = shareLinks("https://dash.example.com/", SHARE_ID);
    expect(links.reportUrl).toBe(`https://dash.example.com/r/${SHARE_ID}`);
    expect(links.badgeUrl).toBe(`https://dash.example.com/api/public/badges/${SHARE_ID}.svg`);
    expect(links.markdown).toBe(
      `[![Security headers grade](${links.badgeUrl})](${links.reportUrl})`,
    );
    expect(links.html).toBe(
      `<a href="${links.reportUrl}"><img src="${links.badgeUrl}" alt="Security headers grade"></a>`,
    );
  });

  it("keeps a non-default port and drops any path the origin came with", () => {
    expect(shareLinks("http://localhost:3000/dashboard/sites", SHARE_ID).reportUrl).toBe(
      `http://localhost:3000/r/${SHARE_ID}`,
    );
  });

  it("refuses ids and origins that could inject markup or another scheme", () => {
    expect(() => shareLinks("https://dash.example.com", `"><script>`)).toThrow(TypeError);
    expect(() => normalizeOrigin("javascript:alert(1)")).toThrow(TypeError);
    expect(() => normalizeOrigin("not a url")).toThrow();
    expect(() => publicReportHref("x")).toThrow(TypeError);
    expect(PUBLIC_REPORT_PREFIX).toBe("/r");
  });
});

describe("shareErrorMessage", () => {
  const error = (code: string) =>
    new ApiError({ status: 409, code, message: "x", requestId: "r", retryAfterSeconds: null });

  it("explains the two sharing conflicts", () => {
    expect(shareErrorMessage(error("SITE_NOT_VERIFIED"))).toMatch(/Verify this domain/);
    expect(shareErrorMessage(error("SHARING_DISABLED"))).toMatch(/Sharing is off/);
  });
});

describe("schemas", () => {
  it("rejects a share whose enabled flag disagrees with its id", () => {
    expect(shareSchema.safeParse(SHARE).success).toBe(true);
    expect(shareSchema.safeParse({ ...SHARE, enabled: false }).success).toBe(false);
    expect(shareSchema.safeParse({ ...SHARE, shareId: null, sharedAt: null }).success).toBe(false);
    expect(shareSchema.safeParse({ ...SHARE, shareId: "short" }).success).toBe(false);
  });

  it("accepts a public report with or without a scan", () => {
    expect(publicReportSchema.safeParse({ url: "https://a.example", scan: null }).success).toBe(
      true,
    );
    expect(publicReportSchema.safeParse({ url: "javascript:alert(1)", scan: null }).success).toBe(
      false,
    );
  });
});

describe("share methods", () => {
  it("reads, enables, rotates and disables with the right method, path and CSRF token", async () => {
    const { api, calls } = await signedIn(
      json(200, { ...SHARE, enabled: false, shareId: null, sharedAt: null }),
      json(200, SHARE),
      json(200, SHARE),
      new Response(null, { status: 204 }),
    );
    expect((await api.getShare(SITE_ID)).enabled).toBe(false);
    expect((await api.enableShare(SITE_ID)).shareId).toBe(SHARE_ID);
    await api.rotateShare(SITE_ID);
    await api.disableShare(SITE_ID);
    expect(calls.map((c) => `${c.method} ${c.url}`)).toEqual([
      `GET /api/sites/${SITE_ID}/share`,
      `PUT /api/sites/${SITE_ID}/share`,
      `POST /api/sites/${SITE_ID}/share/rotate`,
      `DELETE /api/sites/${SITE_ID}/share`,
    ]);
    expect(calls.slice(1).every((c) => c.headers.get(CSRF_HEADER) === "csrf-1")).toBe(true);
  });

  it("fetches a public report without signing in, and rejects bad ids without a request", async () => {
    const fake = fakeFetch(json(200, { url: "https://a.example", scan: null }));
    const api = createApiClient({ baseUrl: "/api", fetch: fake.fetch });
    await expect(api.getPublicReport(SHARE_ID)).resolves.toEqual({
      url: "https://a.example",
      scan: null,
    });
    expect(fake.calls[0]?.url).toBe(`/api/public/reports/${SHARE_ID}`);
    await expect(api.getPublicReport("../../auth/session")).rejects.toThrow(TypeError);
    expect(fake.calls).toHaveLength(1);
  });

  it("rejects a malformed site id without a request", async () => {
    const { api, calls } = await signedIn();
    await expect(api.enableShare("../auth/logout")).rejects.toThrow(TypeError);
    expect(calls).toHaveLength(0);
  });
});

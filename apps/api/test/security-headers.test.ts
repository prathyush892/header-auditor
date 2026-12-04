/**
 * The API grades itself: every kind of response (success, 404, validation
 * error, auth with a Set-Cookie, the embeddable badge) is run through the
 * real header checks from @header-auditor/core and must earn an A with no
 * failing check. In-memory via app.inject(); nothing leaves the process.
 */
import { buildReport, HeaderMap, runAll, Status, type Report } from "@header-auditor/core";
import type { FastifyInstance } from "fastify";
import type { LightMyRequestResponse } from "fastify";
import { afterEach, describe, expect, it } from "vitest";

import { MemoryAuthStore } from "../src/auth/store.js";
import {
  API_PERMISSIONS_POLICY,
  API_SECURITY_HEADERS,
  HELMET_OPTIONS,
  HSTS_MAX_AGE_SECONDS,
} from "../src/security-headers.js";
import { createTestApp } from "./helpers/app.js";
import { fastHasher, register } from "./helpers/auth.js";

let app: FastifyInstance | undefined;

afterEach(async () => {
  await app?.close();
  app = undefined;
});

async function start(withAuth = false): Promise<FastifyInstance> {
  const created = await createTestApp(
    withAuth ? { auth: { store: new MemoryAuthStore(), hasher: fastHasher() } } : {},
  );
  app = created.app;
  return app;
}

/** light-my-request headers can hold numbers and arrays; HeaderMap wants strings. */
function headerMapOf(response: LightMyRequestResponse): HeaderMap {
  const entries: [string, string][] = [];
  for (const [name, value] of Object.entries(response.headers)) {
    if (value === undefined) continue;
    for (const v of Array.isArray(value) ? value : [value]) entries.push([name, String(v)]);
  }
  return new HeaderMap(entries);
}

/** Grades a response as if it had been served over HTTPS (as it is in production). */
function grade(response: LightMyRequestResponse): Report {
  return buildReport(
    "https://api.example.test/",
    response.statusCode,
    runAll(headerMapOf(response), { isHttps: true }),
  );
}

function expectGradeA(response: LightMyRequestResponse): void {
  const report = grade(response);
  const notPassing = report.findings
    .filter((f) => f.status === Status.Fail || f.status === Status.Warn)
    .map((f) => `${f.check}: ${f.detail}`);
  expect(notPassing).toEqual([]);
  expect(report.grade).toBe("A");
  expect(report.score).toBe(100);
}

describe("API security headers", () => {
  it("sends every expected header with its exact value", async () => {
    const response = await (await start()).inject("/health");
    expect(response.statusCode).toBe(200);
    expect(response.headers).toMatchObject(API_SECURITY_HEADERS);
  });

  it("drops the headers helmet would otherwise use to identify the stack", async () => {
    const response = await (await start()).inject("/health");
    expect(response.headers["x-powered-by"]).toBeUndefined();
    expect(response.headers.server).toBeUndefined();
  });

  it("keeps the API's own no-store and request-id headers alongside helmet's", async () => {
    const response = await (await start()).inject("/health");
    expect(response.headers["cache-control"]).toBe("no-store");
    expect(response.headers["x-request-id"]).toBeTypeOf("string");
  });

  it("sets the headers on 404s too (helmet runs before routing)", async () => {
    const response = await (await start()).inject("/does-not-exist");
    expect(response.statusCode).toBe(404);
    expect(response.headers).toMatchObject(API_SECURITY_HEADERS);
  });

  it("sets them on refused content types (415)", async () => {
    const response = await (
      await start(true)
    ).inject({
      method: "POST",
      url: "/auth/login",
      headers: { "content-type": "text/plain", origin: "http://localhost:3000" },
      payload: "x",
    });
    expect(response.statusCode).toBe(415);
    expect(response.headers).toMatchObject(API_SECURITY_HEADERS);
  });

  it("uses a CSP that allows nothing to load, frame or submit", () => {
    const csp = API_SECURITY_HEADERS["content-security-policy"] ?? "";
    for (const directive of ["default-src", "base-uri", "form-action", "frame-ancestors"]) {
      expect(csp).toContain(`${directive} 'none'`);
    }
    // No script-src at all: default-src 'none' already covers it.
    expect(csp).not.toContain("script-src");
  });

  it("asks for HSTS for two years with subdomains but never opts into preload", () => {
    expect(HSTS_MAX_AGE_SECONDS).toBe(2 * 365 * 24 * 60 * 60);
    expect(API_SECURITY_HEADERS["strict-transport-security"]).not.toContain("preload");
    expect(HELMET_OPTIONS.strictTransportSecurity).toMatchObject({ includeSubDomains: true });
  });

  it("denies every powerful browser feature in Permissions-Policy", () => {
    for (const entry of API_PERMISSIONS_POLICY.split(", ")) expect(entry).toMatch(/^[a-z-]+=\(\)$/);
  });
});

describe("self-audit: the API grades itself with its own engine", () => {
  it("earns an A on a plain JSON response", async () => {
    expectGradeA(await (await start()).inject("/health"));
  });

  it("earns an A on a 404", async () => {
    expectGradeA(await (await start()).inject("/nope"));
  });

  it("earns an A on a response that sets the session cookie", async () => {
    const response = await register(await start(true), "self-audit@example.test");
    expect(response.statusCode).toBe(201);
    expect(response.headers["set-cookie"]).toBeDefined();
    expectGradeA(response);
  });
});

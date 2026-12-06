import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { E2eConfigError } from "../src/loopback.js";
import {
  expectedReport,
  MOCK_TARGET_HEADERS,
  type MockTarget,
  startMockTarget,
} from "../src/mock-target.js";

let target: MockTarget;

beforeAll(async () => {
  target = await startMockTarget();
});

afterAll(async () => {
  await target.close();
});

describe("startMockTarget", () => {
  it("listens on 127.0.0.1 with a free port by default", () => {
    expect(target.origin).toBe(`http://127.0.0.1:${String(target.port)}`);
    expect(target.port).toBeGreaterThan(0);
  });

  it("serves the home page with the fixed header profile", async () => {
    const response = await fetch(`${target.origin}/`);
    expect(response.status).toBe(200);
    for (const [name, value] of Object.entries(MOCK_TARGET_HEADERS)) {
      expect(response.headers.get(name)).toBe(value);
    }
    expect(await response.text()).toContain("E2E mock target");
  });

  it("answers HEAD with headers and no body", async () => {
    const response = await fetch(`${target.origin}/`, { method: "HEAD" });
    expect(response.status).toBe(200);
    expect(response.headers.get("server")).toBe("e2e-mock/1.0");
    expect(await response.text()).toBe("");
  });

  it("serves robots.txt, 404s anything else and rejects unsafe methods", async () => {
    expect((await fetch(`${target.origin}/robots.txt`)).status).toBe(200);
    expect((await fetch(`${target.origin}/.well-known/security.txt`)).status).toBe(404);
    const post = await fetch(`${target.origin}/`, { method: "POST", body: "x" });
    expect(post.status).toBe(405);
    expect(post.headers.get("allow")).toBe("GET, HEAD");
  });

  it("records each request's method and path without the query string", async () => {
    await fetch(`${target.origin}/?secret=1`);
    expect(target.requests.at(-1)).toBe("GET /");
  });

  it("refuses to bind to a non-loopback address", async () => {
    await expect(startMockTarget({ host: "0.0.0.0" })).rejects.toBeInstanceOf(E2eConfigError);
  });
});

describe("expectedReport", () => {
  it("grades the profile as plain http: a mid grade with failures to show", () => {
    const report = expectedReport("http://127.0.0.1:1/");
    expect(report.grade).not.toBe("A");
    expect(report.grade).not.toBe("F");
    const failing = report.findings.filter((f) => f.status === "fail").map((f) => f.check);
    expect(failing).toContain("Content-Security-Policy");
    // HTTPS-only checks don't count over http.
    const hsts = report.findings.find((f) => f.check === "Strict-Transport-Security");
    expect(hsts?.weight ?? 0).toBe(0);
  });
});

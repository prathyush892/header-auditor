/**
 * The README screenshots tell a story (F → D → A, then a regression to B).
 * These tests pin that story to what the engine actually says, and prove the
 * stack serves a switched profile to the next scan.
 */
import { createPasswordHasher } from "@header-auditor/api";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import {
  DEMO_PROFILES,
  demoHeaders,
  demoProfile,
  type DemoProfileName,
  demoReport,
} from "../src/demo-profiles.js";
import { MOCK_TARGET_HEADERS, startMockTarget } from "../src/mock-target.js";
import { type RunningStack, startStack } from "../src/stack.js";

const WEB_ORIGIN = "http://127.0.0.1:3000";
const quiet = { info: () => undefined, warn: () => undefined, error: () => undefined };

describe("demo profiles", () => {
  it("are in scan order with unique names", () => {
    expect(DEMO_PROFILES.map((p) => p.name)).toEqual([
      "launch",
      "basics",
      "hardened",
      "regression",
    ]);
  });

  it("climb from F to A and then regress, as the README says", () => {
    const grades = DEMO_PROFILES.map((p) => demoReport(p.name).grade);
    expect(grades).toEqual(["F", "D", "A", "B"]);
    const scores = DEMO_PROFILES.map((p) => demoReport(p.name).score);
    expect(scores[0]).toBeLessThan(scores[1] ?? 0);
    expect(scores[1]).toBeLessThan(scores[2] ?? 0);
    expect(scores[3]).toBeLessThan(scores[2] ?? 0);
  });

  it("make the regression visible as CSP and COOP findings in the diff", () => {
    const hardened = demoReport("hardened");
    const regression = demoReport("regression");
    const worse = regression.findings
      .filter((finding) => {
        const before = hardened.findings.find((f) => f.check === finding.check);
        return before?.status === "pass" && finding.status !== "pass";
      })
      .map((finding) => finding.check);
    expect(worse).toEqual(["Content-Security-Policy", "Cross-Origin-Opener-Policy"]);
  });

  it("expose version numbers only at launch", () => {
    const disclosure = (name: DemoProfileName) =>
      demoReport(name).findings.find((f) => f.check === "Information disclosure")?.status;
    expect(disclosure("launch")).toBe("warn");
    for (const name of ["basics", "hardened", "regression"] as const) {
      expect(disclosure(name)).toBe("pass");
    }
  });

  it("are frozen", () => {
    expect(Object.isFrozen(DEMO_PROFILES)).toBe(true);
    for (const profile of DEMO_PROFILES) expect(Object.isFrozen(profile.headers)).toBe(true);
  });

  it("reject an unknown profile name", () => {
    expect(() => demoProfile("nope" as DemoProfileName)).toThrow(RangeError);
  });
});

describe("demoHeaders", () => {
  it("starts at launch and switches on use()", () => {
    const demo = demoHeaders();
    expect(demo.current()).toBe("launch");
    expect(demo.source()).toBe(demoProfile("launch").headers);
    demo.use("hardened");
    expect(demo.current()).toBe("hardened");
    expect(demo.source()).toBe(demoProfile("hardened").headers);
  });

  it("is read by the mock target on every request", async () => {
    const demo = demoHeaders("basics");
    const target = await startMockTarget({ headers: demo.source });
    try {
      const first = await fetch(`${target.origin}/`);
      expect(first.headers.get("x-frame-options")).toBe("DENY");
      demo.use("hardened");
      const second = await fetch(`${target.origin}/`);
      expect(second.headers.get("x-frame-options")).toBeNull();
      expect(second.headers.get("content-security-policy")).toContain("frame-ancestors 'none'");
    } finally {
      await target.close();
    }
  });

  it("leaves the default mock target on its fixed profile", async () => {
    const target = await startMockTarget();
    try {
      const response = await fetch(`${target.origin}/`);
      expect(response.headers.get("server")).toBe(MOCK_TARGET_HEADERS.server);
    } finally {
      await target.close();
    }
  });
});

describe("the screenshot scenario through the real stack", () => {
  const demo = demoHeaders();
  let stack: RunningStack;

  beforeAll(async () => {
    stack = await startStack({
      apiPort: 0,
      targetPort: 0,
      targetHeaders: demo.source,
      webOrigin: WEB_ORIGIN,
      logLevel: "silent",
      hasher: createPasswordHasher({ memoryCost: 64, timeCost: 1, parallelism: 1 }),
      logger: quiet,
    });
  });

  afterAll(async () => {
    await stack.close();
  });

  async function call(method: string, path: string, cookie: string, csrf: string, body?: unknown) {
    const response = await fetch(`${stack.apiUrl}${path}`, {
      method,
      headers: {
        origin: WEB_ORIGIN,
        cookie,
        "x-csrf-token": csrf,
        ...(body === undefined ? {} : { "content-type": "application/json" }),
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    return { status: response.status, json: (await response.json()) as Record<string, unknown> };
  }

  it("stores the grade each profile gets, scan after scan", async () => {
    const register = await fetch(`${stack.apiUrl}/auth/register`, {
      method: "POST",
      headers: { origin: WEB_ORIGIN, "content-type": "application/json" },
      body: JSON.stringify({ email: "demo@example.com", password: "correct horse battery staple" }),
    });
    expect(register.status).toBe(201);
    const cookie = (register.headers.getSetCookie()[0] ?? "").split(";")[0] ?? "";
    const { csrfToken } = (await register.json()) as { csrfToken: string };

    const site = await call("POST", "/sites", cookie, csrfToken, {
      name: "Demo storefront",
      url: stack.target.origin,
    });
    expect(site.status).toBe(201);
    const siteId = String(site.json.id);

    const stored: string[] = [];
    for (const profile of DEMO_PROFILES) {
      demo.use(profile.name);
      const started = await call("POST", `/sites/${siteId}/scans`, cookie, csrfToken);
      expect(started.status).toBe(202);
      await stack.idle();
      const scan = await call(
        "GET",
        `/sites/${siteId}/scans/${String(started.json.id)}`,
        cookie,
        csrfToken,
      );
      const expected = demoReport(profile.name, `${stack.target.origin}/`);
      expect(scan.json).toMatchObject({
        status: "succeeded",
        grade: expected.grade,
        score: expected.score,
      });
      stored.push(String(scan.json.grade));
    }
    expect(stored).toEqual(["F", "D", "A", "B"]);
  });
});

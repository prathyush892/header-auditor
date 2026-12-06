/**
 * The stack end to end over HTTP, without a browser: what the Playwright spec
 * does through the dashboard, done with fetch against the API. Runs in
 * `pnpm test`, so a broken stack is caught before the browser job.
 */
import { createPasswordHasher } from "@header-auditor/api";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { expectedReport } from "../src/mock-target.js";
import { apiEnv, type RunningStack, startStack, validateWebOrigin } from "../src/stack.js";

const WEB_ORIGIN = "http://127.0.0.1:3000";
const quiet = { info: () => undefined, warn: () => undefined, error: () => undefined };

let stack: RunningStack;

beforeAll(async () => {
  stack = await startStack({
    apiPort: 0,
    targetPort: 0,
    webOrigin: WEB_ORIGIN,
    logLevel: "silent",
    hasher: createPasswordHasher({ memoryCost: 64, timeCost: 1, parallelism: 1 }),
    logger: quiet,
  });
});

afterAll(async () => {
  await stack.close();
});

interface Session {
  readonly cookie: string;
  readonly csrfToken: string;
}

async function call(
  method: string,
  path: string,
  session?: Session,
  body?: unknown,
): Promise<{ status: number; json: Record<string, unknown> }> {
  const headers: Record<string, string> = { origin: WEB_ORIGIN };
  if (body !== undefined) headers["content-type"] = "application/json";
  if (session !== undefined) {
    headers.cookie = session.cookie;
    headers["x-csrf-token"] = session.csrfToken;
  }
  const response = await fetch(`${stack.apiUrl}${path}`, {
    method,
    headers,
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  const text = await response.text();
  return {
    status: response.status,
    json: text === "" ? {} : (JSON.parse(text) as Record<string, unknown>),
  };
}

async function signUp(email: string): Promise<Session> {
  const response = await fetch(`${stack.apiUrl}/auth/register`, {
    method: "POST",
    headers: { origin: WEB_ORIGIN, "content-type": "application/json" },
    body: JSON.stringify({ email, password: "correct horse battery staple" }),
  });
  expect(response.status).toBe(201);
  const [cookie] = response.headers.getSetCookie();
  const body = (await response.json()) as { csrfToken: string };
  return { cookie: (cookie ?? "").split(";")[0] ?? "", csrfToken: body.csrfToken };
}

async function scanToCompletion(session: Session, siteId: string) {
  const started = await call("POST", `/sites/${siteId}/scans`, session);
  expect(started.status).toBe(202);
  const scanId = String(started.json.id);
  await stack.idle();
  return call("GET", `/sites/${siteId}/scans/${scanId}`, session);
}

describe("e2e stack", () => {
  it("scans the mock target for real and stores what the engine graded", async () => {
    const session = await signUp("e2e-stack@example.com");
    const site = await call("POST", "/sites", session, {
      name: "Mock target",
      url: stack.target.origin,
    });
    expect(site.status, JSON.stringify(site.json)).toBe(201);

    const before = stack.target.requests.length;
    const scan = await scanToCompletion(session, String(site.json.id));
    expect(scan.status).toBe(200);

    const expected = expectedReport(`${stack.target.origin}/`);
    expect(scan.json).toMatchObject({
      status: "succeeded",
      grade: expected.grade,
      score: expected.score,
      finalUrl: `${stack.target.origin}/`,
      httpStatus: 200,
    });
    // The engine fetched the page (and the well-known files) over TCP.
    const requests = stack.target.requests.slice(before);
    expect(requests).toContain("GET /");
    expect(requests).toContain("GET /robots.txt");

    const findings = scan.json.findings as { check: string; detail: string }[];
    const disclosure = findings.find((f) => f.check === "Information disclosure");
    expect(disclosure?.detail).toContain("e2e-mock/1.0");
  });

  it("keeps the SSRF guard on for every loopback address except the target's", async () => {
    // A site on a different loopback address is outside the engine's allow-list.
    const session = await signUp("e2e-ssrf@example.com");
    const site = await call("POST", "/sites", session, {
      name: "Elsewhere",
      url: "http://127.0.0.2:9",
    });
    expect(site.status).toBe(201);
    const scan = await scanToCompletion(session, String(site.json.id));
    expect(scan.json).toMatchObject({
      status: "failed",
      error: "The site resolves to a private or reserved network address, which is not scanned.",
    });
  });

  it("rejects state-changing requests from origins other than the dashboard", async () => {
    const response = await fetch(`${stack.apiUrl}/auth/register`, {
      method: "POST",
      headers: { origin: "http://evil.example", "content-type": "application/json" },
      body: JSON.stringify({ email: "x@example.com", password: "correct horse battery staple" }),
    });
    expect(response.status).toBe(403);
  });
});

describe("stack configuration", () => {
  it("builds the API env from scratch, with private targets allowed only for this stack", () => {
    expect(
      apiEnv({ host: "127.0.0.1", apiPort: 3001, webOrigin: WEB_ORIGIN, logLevel: "warn" }),
    ).toEqual({
      NODE_ENV: "development",
      LOG_LEVEL: "warn",
      API_HOST: "127.0.0.1",
      API_PORT: "3001",
      API_ALLOWED_ORIGINS: WEB_ORIGIN,
      AUTH_COOKIE_SECURE: "false",
      SITES_ALLOW_PRIVATE_TARGETS: "true",
    });
  });

  it.each(["http://localhost:3000", "http://127.0.0.1:3000"])("accepts web origin %s", (origin) => {
    expect(validateWebOrigin(origin)).toBe(origin);
  });

  it.each([
    "not a url",
    "https://127.0.0.1:3000",
    "http://127.0.0.1:3000/",
    "http://localhost.example:3000",
    "http://0.0.0.0:3000",
    "http://10.0.0.5:3000",
  ])("rejects web origin %s", (origin) => {
    expect(() => validateWebOrigin(origin)).toThrow();
  });

  it("refuses to start on a non-loopback host", async () => {
    await expect(
      startStack({ host: "0.0.0.0", apiPort: 0, targetPort: 0, webOrigin: WEB_ORIGIN }),
    ).rejects.toThrow(/loopback-only/);
  });
});

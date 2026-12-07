import { NextRequest } from "next/server";
import { afterEach, describe, expect, it, vi } from "vitest";

import { isValidNonce, NONCE_HEADER } from "@/lib/csp";
import { config, isDashboardPath, middleware } from "@/middleware";

function request(path: string, init: { cookie?: string; headers?: Record<string, string> } = {}) {
  const headers: Record<string, string> = { ...init.headers };
  if (init.cookie !== undefined) headers.cookie = init.cookie;
  return new NextRequest(new URL(path, "http://localhost:3000"), { headers });
}

function nonceOf(csp: string | null): string | undefined {
  return /'nonce-([^']+)'/.exec(csp ?? "")?.[1];
}

/** Next.js passes overridden request headers to the app as x-middleware-request-<name>. */
function forwarded(response: Response, name: string): string | null {
  return response.headers.get(`x-middleware-request-${name}`);
}

describe("middleware matcher", () => {
  const [rule] = config.matcher;

  it("skips the API proxy, static assets and the favicon", () => {
    // eslint-disable-next-line security/detect-non-literal-regexp -- our own build-time matcher literal
    const pattern = new RegExp(`^${rule?.source ?? ""}$`);
    for (const path of ["/", "/login", "/dashboard", "/dashboard/sites/x", "/r/abc"]) {
      expect(pattern.test(path), path).toBe(true);
    }
    for (const path of [
      "/api/health",
      "/_next/static/chunks/a.js",
      "/_next/image",
      "/favicon.ico",
    ]) {
      expect(pattern.test(path), path).toBe(false);
    }
  });

  it("skips router prefetches", () => {
    expect(rule?.missing.map((m) => m.key)).toEqual(["next-router-prefetch", "purpose"]);
  });
});

describe("isDashboardPath", () => {
  it.each([
    ["/dashboard", true],
    ["/dashboard/", true],
    ["/dashboard/sites/1", true],
    ["/dashboards", false],
    ["/login", false],
    ["/", false],
  ])("%s → %s", (path, expected) => {
    expect(isDashboardPath(path)).toBe(expected);
  });
});

describe("middleware: Content-Security-Policy", () => {
  it("sets a nonce CSP on every page response", () => {
    const response = middleware(request("/login"));
    const csp = response.headers.get("content-security-policy");
    expect(csp).toContain("'strict-dynamic'");
    expect(isValidNonce(nonceOf(csp) ?? "")).toBe(true);
  });

  it("hands Next.js the same nonce on the request (CSP and x-nonce)", () => {
    const response = middleware(request("/"));
    const csp = response.headers.get("content-security-policy");
    expect(forwarded(response, "content-security-policy")).toBe(csp);
    expect(forwarded(response, NONCE_HEADER)).toBe(nonceOf(csp));
  });

  it("uses a different nonce for every response", () => {
    const a = nonceOf(middleware(request("/")).headers.get("content-security-policy"));
    const b = nonceOf(middleware(request("/")).headers.get("content-security-policy"));
    expect(a).not.toBe(b);
  });

  it("overwrites an x-nonce sent by the client", () => {
    const response = middleware(request("/", { headers: { [NONCE_HEADER]: "attacker" } }));
    expect(forwarded(response, NONCE_HEADER)).not.toBe("attacker");
    expect(isValidNonce(forwarded(response, NONCE_HEADER) ?? "")).toBe(true);
  });

  it("sets the CSP on the /login redirect too", () => {
    const response = middleware(request("/dashboard"));
    expect(response.status).toBe(307);
    expect(response.headers.get("content-security-policy")).toContain("frame-ancestors 'none'");
  });
});

describe("middleware: session gate", () => {
  it("sends a visitor without a session cookie to /login", () => {
    const response = middleware(request("/dashboard"));
    expect(response.status).toBe(307);
    expect(response.headers.get("location")).toBe("http://localhost:3000/login");
  });

  it("keeps where they were going in ?next=", () => {
    const response = middleware(request("/dashboard/sites?page=2"));
    expect(response.headers.get("location")).toBe(
      "http://localhost:3000/login?next=%2Fdashboard%2Fsites%3Fpage%3D2",
    );
  });

  it.each(["ha_session=x", "__Host-ha_session=x"])("lets %s through", (cookie) => {
    const response = middleware(request("/dashboard", { cookie }));
    expect(response.headers.get("location")).toBeNull();
    expect(response.headers.get("x-middleware-next")).toBe("1");
  });

  it("lets public pages through without a cookie", () => {
    for (const path of ["/", "/login", "/register", "/r/abc"]) {
      const response = middleware(request(path));
      expect(response.headers.get("location"), path).toBeNull();
      expect(response.headers.get("x-middleware-next"), path).toBe("1");
    }
  });

  it("ignores a forged Host header when building the redirect", () => {
    const response = middleware(request("/dashboard", { headers: { host: "evil.example" } }));
    expect(response.headers.get("location")).toBe("http://localhost:3000/login");
  });

  it("ignores unrelated cookies", () => {
    expect(middleware(request("/dashboard", { cookie: "theme=dark" })).status).toBe(307);
  });
});

describe("middleware: redirect behind a public domain (WEB_PUBLIC_ORIGIN)", () => {
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it("uses the configured origin, not the server's own host", () => {
    vi.stubEnv("WEB_PUBLIC_ORIGIN", "https://audit.example.com");
    const response = middleware(request("/dashboard/sites?page=2"));
    expect(response.status).toBe(307);
    expect(response.headers.get("location")).toBe(
      "https://audit.example.com/login?next=%2Fdashboard%2Fsites%3Fpage%3D2",
    );
  });

  it("still ignores forged Host and X-Forwarded-Host headers", () => {
    vi.stubEnv("WEB_PUBLIC_ORIGIN", "https://audit.example.com");
    const response = middleware(
      request("/dashboard", {
        headers: { host: "evil.example", "x-forwarded-host": "evil.example" },
      }),
    );
    expect(response.headers.get("location")).toBe("https://audit.example.com/login");
  });

  it("refuses to run with an invalid origin rather than redirect somewhere wrong", () => {
    vi.stubEnv("WEB_PUBLIC_ORIGIN", "http://audit.example.com");
    expect(() => middleware(request("/dashboard"))).toThrow(/https/);
  });
});

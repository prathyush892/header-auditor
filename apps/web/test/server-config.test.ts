import { describe, expect, it } from "vitest";

import {
  DEFAULT_API_INTERNAL_URL,
  headerRules,
  HSTS_VALUE,
  parseApiInternalUrl,
  parseNextOutput,
  SECURITY_HEADERS,
  WebConfigError,
} from "@/lib/server-config";

describe("parseApiInternalUrl", () => {
  it("defaults to the local API", () => {
    expect(parseApiInternalUrl(undefined)).toBe(DEFAULT_API_INTERNAL_URL);
    expect(parseApiInternalUrl("  ")).toBe(DEFAULT_API_INTERNAL_URL);
  });

  it("accepts an origin, with or without a trailing slash", () => {
    expect(parseApiInternalUrl("http://api:3001")).toBe("http://api:3001");
    expect(parseApiInternalUrl("https://api.internal/")).toBe("https://api.internal");
  });

  it.each([
    ["not a URL", "api:3001:x"],
    ["relative", "/api"],
    ["another scheme", "file:///etc/passwd"],
    ["credentials", "http://user:pass@api:3001"],
    ["a path", "http://api:3001/v1"],
    ["a query", "http://api:3001?x=1"],
    ["a fragment", "http://api:3001#x"],
  ])("rejects %s", (_label, value) => {
    expect(() => parseApiInternalUrl(value)).toThrow(WebConfigError);
  });
});

describe("SECURITY_HEADERS", () => {
  const byName = new Map(SECURITY_HEADERS.map((h) => [h.key.toLowerCase(), h.value]));

  it("forbids framing for browsers that predate CSP frame-ancestors", () => {
    expect(byName.get("x-frame-options")).toBe("DENY");
  });

  it("leaves Content-Security-Policy to the middleware (it needs a per-request nonce)", () => {
    expect(byName.has("content-security-policy")).toBe(false);
  });

  it("asks for HSTS for two years with subdomains, without preload", () => {
    expect(byName.get("strict-transport-security")).toBe(HSTS_VALUE);
    expect(HSTS_VALUE).toBe("max-age=63072000; includeSubDomains");
  });

  it("does not set Cross-Origin-Resource-Policy (the proxied badge must stay embeddable)", () => {
    expect(byName.has("cross-origin-resource-policy")).toBe(false);
  });

  it("sets nosniff and a referrer policy", () => {
    expect(byName.get("x-content-type-options")).toBe("nosniff");
    expect(byName.get("referrer-policy")).toBe("strict-origin-when-cross-origin");
  });
});

describe("headerRules", () => {
  it("applies the security headers everywhere", () => {
    const [all] = headerRules();
    expect(all?.source).toBe("/:path*");
    expect(all?.headers).toEqual(SECURITY_HEADERS);
  });

  it("sends no Referer at all from public report pages, after the global rule", () => {
    const last = headerRules().at(-1);
    expect(last?.source).toBe("/r/:path*");
    expect(last?.headers).toEqual([{ key: "Referrer-Policy", value: "no-referrer" }]);
  });
});

describe("parseNextOutput", () => {
  it("is undefined when unset or empty (next start keeps working)", () => {
    expect(parseNextOutput(undefined)).toBeUndefined();
    expect(parseNextOutput(" ")).toBeUndefined();
  });

  it("accepts standalone", () => {
    expect(parseNextOutput("standalone")).toBe("standalone");
    expect(parseNextOutput(" standalone ")).toBe("standalone");
  });

  it.each(["export", "Standalone", "server"])("rejects %s", (value) => {
    expect(() => parseNextOutput(value)).toThrow(WebConfigError);
  });
});

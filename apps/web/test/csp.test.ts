import { describe, expect, it } from "vitest";

import { buildCsp, cspDirectives, generateNonce, isValidNonce } from "@/lib/csp";
import { HeaderMap, checkCsp, Status } from "@header-auditor/core";

const NONCE = "AAAAAAAAAAAAAAAAAAAAAA==";

function directive(csp: string, name: string): string[] | undefined {
  for (const part of csp.split(";")) {
    const [key, ...sources] = part.trim().split(/\s+/);
    if (key === name) return sources;
  }
  return undefined;
}

describe("generateNonce", () => {
  it("returns 16 random bytes in base64", () => {
    const nonce = generateNonce();
    expect(isValidNonce(nonce)).toBe(true);
    expect(atob(nonce)).toHaveLength(16);
  });

  it("never repeats", () => {
    const seen = new Set(Array.from({ length: 1000 }, () => generateNonce()));
    expect(seen.size).toBe(1000);
  });
});

describe("isValidNonce", () => {
  it.each([
    ["empty", ""],
    ["too short", "AAAA"],
    ["a quote (would break out of the source expression)", "AAAAAAAAAAAAAAAAAAAAA'=="],
    ["a space", "AAAAAAAAAAAAAAAAAAAA A=="],
    ["a directive separator", "AAAAAAAAAAAAAAAAAAAAA;=="],
    ["base64url alphabet", "AAAAAAAAAAAAAAAAAAAA-_=="],
  ])("rejects %s", (_label, value) => {
    expect(isValidNonce(value)).toBe(false);
  });
});

describe("buildCsp (production)", () => {
  const csp = buildCsp({ nonce: NONCE });

  it("only runs scripts that carry this response's nonce", () => {
    expect(directive(csp, "script-src")).toEqual([
      "'self'",
      `'nonce-${NONCE}'`,
      "'strict-dynamic'",
    ]);
  });

  it("never allows inline or eval'd code", () => {
    expect(csp).not.toContain("'unsafe-inline'");
    expect(csp).not.toContain("'unsafe-eval'");
  });

  it("nonces styles too, so an injected <style> can't restyle the page", () => {
    expect(directive(csp, "style-src")).toEqual(["'self'", `'nonce-${NONCE}'`]);
  });

  it("locks down plugins, <base>, form targets and framing", () => {
    expect(directive(csp, "object-src")).toEqual(["'none'"]);
    expect(directive(csp, "base-uri")).toEqual(["'self'"]);
    expect(directive(csp, "form-action")).toEqual(["'self'"]);
    expect(directive(csp, "frame-ancestors")).toEqual(["'none'"]);
  });

  it("only connects to its own origin (the API is proxied under /api)", () => {
    expect(directive(csp, "connect-src")).toEqual(["'self'"]);
  });

  it("passes our own CSP check with no weaknesses", () => {
    const finding = checkCsp(new HeaderMap({ "content-security-policy": csp }));
    expect(finding.status).toBe(Status.Pass);
    expect(finding.score).toBe(finding.weight);
  });

  it("lists every directive once, in a fixed order", () => {
    const names = cspDirectives({ nonce: NONCE }).map(([name]) => name);
    expect(new Set(names).size).toBe(names.length);
    expect(names[0]).toBe("default-src");
  });
});

describe("buildCsp (next dev)", () => {
  const csp = buildCsp({ nonce: NONCE, development: true });

  it("adds only what Fast Refresh and dev CSS injection need", () => {
    expect(directive(csp, "script-src")).toContain("'unsafe-eval'");
    expect(directive(csp, "style-src")).toEqual(["'self'", "'unsafe-inline'"]);
    expect(directive(csp, "connect-src")).toEqual(["'self'", "ws:"]);
  });

  it("still keeps inline scripts behind the nonce", () => {
    expect(directive(csp, "script-src")).not.toContain("'unsafe-inline'");
  });
});

describe("buildCsp input validation", () => {
  it("refuses a nonce that could inject directives", () => {
    expect(() => buildCsp({ nonce: "x'; script-src *; '" })).toThrow(TypeError);
  });
});

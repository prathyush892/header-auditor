/**
 * The snippets are checked against the real engine: applying a fix's headers
 * must make core's check pass. If core renames a check or tightens a rule,
 * these tests fail instead of the dashboard quietly offering a stale fix.
 */
import { HeaderMap, runAll } from "@header-auditor/core";
import { describe, expect, it } from "vitest";

import type { ScanFinding } from "@/lib/api";
import { FIXES, fixesFor, fixFor, PLATFORMS, renderSnippet, snippetsFor } from "@/lib/fix-snippets";

function finding(check: string, overrides: Partial<ScanFinding> = {}): ScanFinding {
  return {
    category: "headers",
    check,
    status: "fail",
    detail: "Header missing.",
    weight: 10,
    score: 0,
    recommendation: "",
    ...overrides,
  };
}

/** What a site with no security headers at all gets from the engine. */
const bareFindings = runAll(new HeaderMap({ "content-type": "text/html" }), { isHttps: true });

describe("fix table", () => {
  it("covers every header check the engine can fail", () => {
    const checks = new Set(FIXES.map((fix) => fix.check));
    const failing = bareFindings.filter((f) => f.status === "fail" || f.status === "warn");
    expect(failing.length).toBeGreaterThan(0);
    for (const f of failing) expect(checks, f.check).toContain(f.check);
    // ...and the two that only fail when something is present.
    for (const name of ["Information disclosure", "Cookie flags"]) expect(checks).toContain(name);
  });

  it("names only checks the engine really emits", () => {
    const emitted = new Set(bareFindings.map((f) => f.check));
    for (const fix of FIXES) expect(emitted, fix.check).toContain(fix.check);
  });

  it("makes every check it targets pass when its headers are sent", () => {
    const headers = new HeaderMap([
      ["content-type", "text/html"],
      ...FIXES.flatMap((fix) => fix.headers.map((h) => [h.name, h.value] as [string, string])),
      // The cookie fix sets these flags where the cookie is created.
      ["set-cookie", "session=abc; Path=/; Secure; HttpOnly; SameSite=Lax"],
    ]);
    const results = runAll(headers, { isHttps: true });
    for (const fix of FIXES) {
      const result = results.find((r) => r.check === fix.check);
      expect(result?.status, `${fix.check}: ${result?.detail ?? "missing"}`).toBe("pass");
    }
  });

  it("uses values that are safe inside a double-quoted config string", () => {
    for (const fix of FIXES) {
      for (const h of fix.headers) {
        expect(h.name).toMatch(/^[A-Za-z-]+$/);
        expect(h.value).not.toMatch(/["\\\r\n$`]/);
      }
    }
  });
});

describe("fixFor", () => {
  it("matches header findings that need fixing", () => {
    expect(fixFor(finding("Strict-Transport-Security"))?.check).toBe("Strict-Transport-Security");
    expect(fixFor(finding("Cookie flags", { status: "warn" }))?.check).toBe("Cookie flags");
  });

  it("ignores passes, notes, other categories and unknown checks", () => {
    expect(fixFor(finding("Strict-Transport-Security", { status: "pass" }))).toBeNull();
    expect(fixFor(finding("Strict-Transport-Security", { status: "info" }))).toBeNull();
    expect(fixFor(finding("Strict-Transport-Security", { category: "tls" }))).toBeNull();
    expect(fixFor(finding("TLS protocol", { category: "tls" }))).toBeNull();
    for (const name of ["__proto__", "constructor", "toString", "hasOwnProperty"]) {
      expect(fixFor(finding(name))).toBeNull();
    }
  });

  it("dedupes and keeps table order", () => {
    const fixes = fixesFor([
      finding("Referrer-Policy"),
      finding("Strict-Transport-Security"),
      finding("Referrer-Policy", { status: "warn" }),
      finding("CAA", { category: "dns" }),
    ]);
    expect(fixes.map((f) => f.check)).toEqual(["Strict-Transport-Security", "Referrer-Policy"]);
  });
});

describe("renderSnippet", () => {
  const all = [...FIXES];

  it("nginx: one add_header per header, with always, plus extra directives", () => {
    const text = renderSnippet("nginx", all);
    expect(text).toContain(
      'add_header Strict-Transport-Security "max-age=63072000; includeSubDomains" always;',
    );
    expect(text).toContain('add_header X-Frame-Options "DENY" always;');
    expect(text).toContain("server_tokens off;");
    expect(text).toContain("proxy_cookie_flags ~ secure httponly samesite=lax;");
    const addHeaders = text.split("\n").filter((l) => l.startsWith("add_header "));
    expect(addHeaders).toHaveLength(FIXES.flatMap((f) => f.headers).length);
  });

  it("express: helmet options where helmet has them, setHeader otherwise", () => {
    const text = renderSnippet("express", all);
    expect(text).toContain('import helmet from "helmet";');
    expect(text).toContain(
      "strictTransportSecurity: { maxAge: 63072000, includeSubDomains: true },",
    );
    expect(text).toContain('xFrameOptions: { action: "deny" },');
    expect(text).toContain(
      'res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()");',
    );
    expect(text).toContain('app.disable("x-powered-by");');
    expect(text).not.toContain('res.setHeader("Strict-Transport-Security"');
  });

  it("express: no helmet import when only a manual header is needed", () => {
    const text = renderSnippet("express", fixesFor([finding("Permissions-Policy")]));
    expect(text).not.toContain('from "helmet"');
    expect(text).not.toContain("app.use(\n  helmet");
    expect(text).toContain("res.setHeader(");
  });

  it("nextjs: a headers() entry for every path, and poweredByHeader", () => {
    const text = renderSnippet("nextjs", all);
    expect(text).toContain('{ key: "Cross-Origin-Opener-Policy", value: "same-origin" },');
    expect(text).toContain('return [{ source: "/:path*", headers: securityHeaders }];');
    expect(text).toContain("  poweredByHeader: false,");
    expect(text).toContain("export default nextConfig;");
    expect(text).toContain('import { cookies } from "next/headers";');
  });

  it("nextjs: no headers() block when no header needs adding", () => {
    const text = renderSnippet("nextjs", fixesFor([finding("Information disclosure")]));
    expect(text).not.toContain("headers()");
    expect(text).toContain("poweredByHeader: false,");
  });

  it("refuses to render nothing", () => {
    expect(() => renderSnippet("nginx", [])).toThrow(RangeError);
    expect(snippetsFor([])).toBeNull();
  });

  it("never copies scan data into a snippet", () => {
    const hostile = 'x"; } evil(); /* $(rm -rf ~) `id`\n add_header Set-Cookie "a=b';
    const findings = [
      finding("Strict-Transport-Security", { detail: hostile, recommendation: hostile }),
      finding("Content-Security-Policy", { detail: hostile }),
    ];
    const snippets = snippetsFor(fixesFor(findings));
    expect(snippets).not.toBeNull();
    for (const platform of PLATFORMS) {
      // eslint-disable-next-line security/detect-object-injection -- closed union
      const text = snippets?.[platform] ?? "";
      expect(text).not.toContain("evil");
      expect(text).not.toContain("rm -rf");
    }
  });
});

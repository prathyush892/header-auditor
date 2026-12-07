/**
 * Header profiles for the README screenshots: one fictional site, scanned
 * four times while its headers change, so the dashboard has a real history
 * to draw (a climb to grade A, then a regression to diff against).
 *
 * The screenshots are taken against the mock target on 127.0.0.1 with these
 * headers, scanned by the real engine; nothing here is canned report data.
 * `test/demo-profiles.test.ts` pins the grade each profile gets, so the
 * story the README tells can't silently stop being true.
 */
import { buildReport, HeaderMap, runAll, type Report } from "@header-auditor/core";

import type { HeaderSource } from "./mock-target.js";

export type DemoProfileName = "launch" | "basics" | "hardened" | "regression";

export interface DemoProfile {
  readonly name: DemoProfileName;
  /** What changed on the site, in a sentence. */
  readonly story: string;
  readonly headers: Readonly<Record<string, string>>;
}

const HTML = "text/html; charset=utf-8";

const HARDENED_CSP =
  "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
  "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";

const HARDENED: Readonly<Record<string, string>> = Object.freeze({
  "content-type": HTML,
  "content-security-policy": HARDENED_CSP,
  "x-content-type-options": "nosniff",
  "referrer-policy": "strict-origin-when-cross-origin",
  "permissions-policy": "camera=(), microphone=(), geolocation=()",
  "cross-origin-opener-policy": "same-origin",
  server: "nginx",
  "set-cookie": "sid=demo; Path=/; HttpOnly; SameSite=Lax",
});

/** In scan order. */
export const DEMO_PROFILES: readonly DemoProfile[] = Object.freeze([
  {
    name: "launch",
    story: "Launched with framework defaults: no security headers, versions on display.",
    headers: Object.freeze({
      "content-type": HTML,
      server: "nginx/1.18.0",
      "x-powered-by": "Express",
      "set-cookie": "sid=demo; Path=/",
    }),
  },
  {
    name: "basics",
    story: "Added the easy headers and hid the version numbers.",
    headers: Object.freeze({
      "content-type": HTML,
      "x-content-type-options": "nosniff",
      "x-frame-options": "DENY",
      "referrer-policy": "strict-origin-when-cross-origin",
      server: "nginx",
      "set-cookie": "sid=demo; Path=/; HttpOnly",
    }),
  },
  {
    name: "hardened",
    story: "Shipped a strict CSP, Permissions-Policy, COOP and SameSite cookies.",
    headers: HARDENED,
  },
  {
    name: "regression",
    story: "A later deploy loosened the CSP for an inline script and dropped COOP.",
    headers: Object.freeze({
      ...Object.fromEntries(
        Object.entries(HARDENED).filter(([name]) => name !== "cross-origin-opener-policy"),
      ),
      "content-security-policy": HARDENED_CSP.replace(
        "script-src 'self'",
        "script-src 'self' 'unsafe-inline'",
      ),
    }),
  },
]);

export function demoProfile(name: DemoProfileName): DemoProfile {
  const profile = DEMO_PROFILES.find((candidate) => candidate.name === name);
  if (profile === undefined) throw new RangeError(`unknown demo profile ${JSON.stringify(name)}`);
  return profile;
}

/** The report the engine gives a profile, over plain http like the mock target. */
export function demoReport(name: DemoProfileName, url = "http://127.0.0.1/"): Report {
  return buildReport(
    url,
    200,
    runAll(new HeaderMap({ ...demoProfile(name).headers }), { isHttps: false }),
  );
}

export interface DemoHeaders {
  /** Pass to the mock target; it reads the current profile on every request. */
  readonly source: HeaderSource;
  readonly current: () => DemoProfileName;
  use(name: DemoProfileName): void;
}

/** A switchable header source, starting at the first profile. */
export function demoHeaders(initial: DemoProfileName = "launch"): DemoHeaders {
  let current = demoProfile(initial);
  return {
    source: () => current.headers,
    current: () => current.name,
    use(name) {
      current = demoProfile(name);
    },
  };
}

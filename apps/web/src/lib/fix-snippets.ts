/**
 * Copy-paste configuration that fixes a header finding, for nginx,
 * Express (helmet) and Next.js.
 *
 * Every snippet is built from the constant table below. Nothing from the scan
 * (the finding's `detail`, the scanned site's header values) is ever pasted
 * into a snippet: those strings come from a site we don't control, and a
 * snippet is something people paste into their server config. The finding
 * only selects *which* fixes apply, by check name, through a Map lookup.
 */
import type { ScanFinding } from "./api";

export const PLATFORMS = ["nginx", "express", "nextjs"] as const;
export type Platform = (typeof PLATFORMS)[number];

export const PLATFORM_LABELS: Readonly<Record<Platform, string>> = {
  nginx: "nginx",
  express: "Express (helmet)",
  nextjs: "Next.js",
};

/** The language each snippet is written in, for the code block's label. */
export const PLATFORM_LANGUAGES: Readonly<Record<Platform, string>> = {
  nginx: "nginx",
  express: "javascript",
  nextjs: "typescript",
};

export interface HeaderValue {
  readonly name: string;
  readonly value: string;
}

export interface Fix {
  /** Core's check name (`Finding.check`) this fix answers. */
  readonly check: string;
  /** Headers to send. nginx and Next.js send all of them; Express via `helmet` when it can. */
  readonly headers: readonly HeaderValue[];
  /** A `helmet({ ... })` option that sends the same header, if helmet has one. */
  readonly helmetOption?: string;
  /** Extra nginx directives (inside `server { }`). */
  readonly nginx?: readonly string[];
  /** Extra Express statements, after `const app = express();`. */
  readonly express?: readonly string[];
  /** Extra top-level options in `next.config.ts`. */
  readonly nextConfig?: readonly string[];
  /** Code that lives outside next.config.ts (route handlers, server actions). */
  readonly nextCode?: readonly string[];
  /** One sentence shown above the snippet: what to watch out for. */
  readonly note?: string;
}

export const HSTS_VALUE = "max-age=63072000; includeSubDomains";
export const CSP_VALUE =
  "default-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'";
export const PERMISSIONS_POLICY_VALUE =
  "camera=(), microphone=(), geolocation=(), payment=(), usb=()";

const COOKIE_OPTIONS = '{ secure: true, httpOnly: true, sameSite: "lax" }';

/** In the order the engine runs the header checks (core `runAll`). */
export const FIXES: readonly Fix[] = [
  {
    check: "Strict-Transport-Security",
    headers: [{ name: "Strict-Transport-Security", value: HSTS_VALUE }],
    helmetOption: "strictTransportSecurity: { maxAge: 63072000, includeSubDomains: true }",
    note: "Only send this once every subdomain serves HTTPS: browsers will refuse plain HTTP for two years. Leave out preload until you're sure, it's hard to undo.",
  },
  {
    check: "Content-Security-Policy",
    headers: [{ name: "Content-Security-Policy", value: CSP_VALUE }],
    helmetOption: [
      "contentSecurityPolicy: {",
      "      directives: {",
      `        defaultSrc: ["'self'"],`,
      `        objectSrc: ["'none'"],`,
      `        baseUri: ["'self'"],`,
      `        formAction: ["'self'"],`,
      `        frameAncestors: ["'none'"],`,
      "      },",
      "    }",
    ].join("\n"),
    note: "A starting point, not a drop-in: it blocks inline scripts and third-party sources. Ship it as Content-Security-Policy-Report-Only first and add the sources your pages need.",
  },
  {
    check: "Clickjacking protection",
    headers: [{ name: "X-Frame-Options", value: "DENY" }],
    helmetOption: 'xFrameOptions: { action: "deny" }',
    note: "Modern browsers prefer CSP frame-ancestors; X-Frame-Options covers older ones. Use SAMEORIGIN if you frame your own pages.",
  },
  {
    check: "X-Content-Type-Options",
    headers: [{ name: "X-Content-Type-Options", value: "nosniff" }],
    helmetOption: "xContentTypeOptions: true",
  },
  {
    check: "Referrer-Policy",
    headers: [{ name: "Referrer-Policy", value: "strict-origin-when-cross-origin" }],
    helmetOption: 'referrerPolicy: { policy: "strict-origin-when-cross-origin" }',
  },
  {
    check: "Permissions-Policy",
    headers: [{ name: "Permissions-Policy", value: PERMISSIONS_POLICY_VALUE }],
    // helmet has no Permissions-Policy option: the Express snippet sets it by hand.
    note: "Turns these features off for every page and embedded frame. Allow the ones you use, e.g. camera=(self).",
  },
  {
    check: "Cross-Origin-Opener-Policy",
    headers: [{ name: "Cross-Origin-Opener-Policy", value: "same-origin" }],
    helmetOption: 'crossOriginOpenerPolicy: { policy: "same-origin" }',
    note: "Use same-origin-allow-popups if you open OAuth or payment popups that need window.opener.",
  },
  {
    check: "Information disclosure",
    headers: [],
    nginx: ["server_tokens off;", "proxy_hide_header X-Powered-By;"],
    express: ['app.disable("x-powered-by");'],
    nextConfig: ["poweredByHeader: false,"],
    note: "Hides product names and versions. It doesn't fix anything by itself, it just stops advertising what to look up.",
  },
  {
    check: "Cookie flags",
    headers: [],
    // nginx 1.19.3+: adds the flags to cookies set by the proxied app.
    nginx: ["proxy_cookie_flags ~ secure httponly samesite=lax;"],
    express: [`res.cookie("session", value, ${COOKIE_OPTIONS});`],
    nextCode: [
      'import { cookies } from "next/headers";',
      "",
      "// In a route handler or server action:",
      `(await cookies()).set("session", value, ${COOKIE_OPTIONS});`,
    ],
    note: "Set these on the cookie itself, where it's created. Use SameSite=Strict if nothing links into a signed-in page.",
  },
];

const FIXES_BY_CHECK: ReadonlyMap<string, Fix> = new Map(FIXES.map((fix) => [fix.check, fix]));

/** True when the finding is something to fix (warn/fail), not a pass or a note. */
function needsFix(finding: Pick<ScanFinding, "status">): boolean {
  return finding.status === "fail" || finding.status === "warn";
}

/** The fix for one finding, or null when it passed or no snippet applies (TLS, DNS, ...). */
export function fixFor(finding: Pick<ScanFinding, "category" | "check" | "status">): Fix | null {
  if (finding.category !== "headers" || !needsFix(finding)) return null;
  // A Map, so a check named "__proto__" or "constructor" can't match anything.
  return FIXES_BY_CHECK.get(finding.check) ?? null;
}

/** Every distinct fix the findings call for, in table order. */
export function fixesFor(
  findings: readonly Pick<ScanFinding, "category" | "check" | "status">[],
): Fix[] {
  const wanted = new Set(findings.map(fixFor).filter((fix) => fix !== null));
  return FIXES.filter((fix) => wanted.has(fix));
}

function indent(lines: readonly string[], spaces: number): string[] {
  const pad = " ".repeat(spaces);
  return lines.map((line) => (line === "" ? "" : `${pad}${line}`));
}

/** JS string literal for a header name or value. JSON's escaping is valid JS. */
function js(value: string): string {
  return JSON.stringify(value);
}

function renderNginx(fixes: readonly Fix[]): string {
  const lines = [
    "# Inside server { }. `always` also adds headers to error responses.",
    "# An add_header inside a location { } drops every server-level add_header,",
    "# so repeat these there if you use one.",
  ];
  for (const fix of fixes) {
    for (const h of fix.headers) lines.push(`add_header ${h.name} "${h.value}" always;`);
    lines.push(...(fix.nginx ?? []));
  }
  return lines.join("\n");
}

function renderExpress(fixes: readonly Fix[]): string {
  const helmetOptions = fixes.flatMap((fix) =>
    fix.helmetOption === undefined ? [] : [fix.helmetOption],
  );
  const manual = fixes.flatMap((fix) => (fix.helmetOption === undefined ? fix.headers : []));
  const extra = fixes.flatMap((fix) => fix.express ?? []);

  const lines = ['import express from "express";'];
  if (helmetOptions.length > 0) lines.push('import helmet from "helmet";');
  lines.push("", "const app = express();");
  if (helmetOptions.length > 0) {
    lines.push(
      "",
      "app.use(",
      "  helmet({",
      ...helmetOptions.map((option) => `    ${option},`),
      "  }),",
      ");",
    );
  }
  if (manual.length > 0) {
    lines.push(
      "",
      "// helmet doesn't set these, so set them on every response.",
      "app.use((req, res, next) => {",
      ...manual.map((h) => `  res.setHeader(${js(h.name)}, ${js(h.value)});`),
      "  next();",
      "});",
    );
  }
  if (extra.length > 0) lines.push("", ...extra);
  return lines.join("\n");
}

function renderNextjs(fixes: readonly Fix[]): string {
  const headers = fixes.flatMap((fix) => fix.headers);
  const options = fixes.flatMap((fix) => fix.nextConfig ?? []);
  const code = fixes.flatMap((fix) => fix.nextCode ?? []);

  const lines = ["// next.config.ts", 'import type { NextConfig } from "next";', ""];
  if (headers.length > 0) {
    lines.push(
      "const securityHeaders = [",
      ...headers.map((h) => `  { key: ${js(h.name)}, value: ${js(h.value)} },`),
      "];",
      "",
    );
  }
  lines.push("const nextConfig: NextConfig = {", ...indent(options, 2));
  if (headers.length > 0) {
    lines.push(
      "  async headers() {",
      '    return [{ source: "/:path*", headers: securityHeaders }];',
      "  },",
    );
  }
  lines.push("};", "", "export default nextConfig;");
  if (code.length > 0) lines.push("", ...code);
  return lines.join("\n");
}

const RENDERERS: Readonly<Record<Platform, (fixes: readonly Fix[]) => string>> = {
  nginx: renderNginx,
  express: renderExpress,
  nextjs: renderNextjs,
};

/** One config snippet applying all `fixes`; throws on an empty list (nothing to render). */
export function renderSnippet(platform: Platform, fixes: readonly Fix[]): string {
  if (fixes.length === 0) throw new RangeError("renderSnippet needs at least one fix");
  // eslint-disable-next-line security/detect-object-injection -- platform is a closed union
  return RENDERERS[platform](fixes);
}

export type Snippets = Readonly<Record<Platform, string>>;

/** The snippet for every platform, or null when there's nothing to fix. */
export function snippetsFor(fixes: readonly Fix[]): Snippets | null {
  if (fixes.length === 0) return null;
  return {
    nginx: renderSnippet("nginx", fixes),
    express: renderSnippet("express", fixes),
    nextjs: renderSnippet("nextjs", fixes),
  };
}

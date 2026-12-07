/**
 * Build/start-time settings for the web app, read by next.config.ts.
 *
 * Only server-side values live here. Nothing in this file is prefixed
 * `NEXT_PUBLIC_`, so none of it is inlined into the browser bundle.
 */
export const DEFAULT_API_INTERNAL_URL = "http://127.0.0.1:3001";
export { API_PROXY_PREFIX } from "./api/client";

export class WebConfigError extends Error {
  override readonly name = "WebConfigError";
}

/**
 * Where Next.js forwards `/api/*`. Must be a bare http(s) origin: a path,
 * query or credentials in it would end up in every proxied request.
 */
export function parseApiInternalUrl(value: string | undefined): string {
  const raw = value === undefined || value.trim() === "" ? DEFAULT_API_INTERNAL_URL : value.trim();
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new WebConfigError(
      `API_INTERNAL_URL must be an absolute URL, got ${JSON.stringify(raw)}`,
    );
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new WebConfigError(`API_INTERNAL_URL must use http or https, got ${url.protocol}`);
  }
  if (url.username !== "" || url.password !== "") {
    throw new WebConfigError("API_INTERNAL_URL must not contain credentials");
  }
  if ((url.pathname !== "/" && url.pathname !== "") || url.search !== "" || url.hash !== "") {
    throw new WebConfigError(
      "API_INTERNAL_URL must be an origin only (no path, query or fragment)",
    );
  }
  return url.origin;
}

/**
 * `NEXT_OUTPUT=standalone` (set by the Dockerfile) makes `next build` emit a
 * self-contained server: `.next/standalone` with only the files the server
 * actually imports, traced from the code, instead of all of node_modules.
 * Unset keeps the default output, which `next start` needs (local runs, the
 * self-audit and the e2e test).
 */
export function parseNextOutput(value: string | undefined): "standalone" | undefined {
  const raw = value?.trim() ?? "";
  if (raw === "") return undefined;
  if (raw === "standalone") return "standalone";
  throw new WebConfigError(`NEXT_OUTPUT must be "standalone" or unset, got ${JSON.stringify(raw)}`);
}

export interface HeaderEntry {
  readonly key: string;
  readonly value: string;
}

/** Two years; matches the API (apps/api/src/security-headers.ts). */
export const HSTS_VALUE = "max-age=63072000; includeSubDomains";

/**
 * Static security headers for every response, set from next.config.ts.
 *
 * Content-Security-Policy is not here: it carries a per-request nonce, so
 * src/middleware.ts sets it. HSTS is sent unconditionally because browsers
 * ignore it on plain-http responses (RFC 6797 §8.1); behind TLS it is what
 * stops a downgrade on the next visit. No `preload`: that commits the whole
 * domain and is the deployer's decision.
 *
 * No Cross-Origin-Resource-Policy: these rules also cover the /api proxy, and
 * the grade badge served through it must stay embeddable on other sites.
 */
export const SECURITY_HEADERS: readonly HeaderEntry[] = [
  { key: "Strict-Transport-Security", value: HSTS_VALUE },
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
  // Legacy twin of CSP frame-ancestors, for browsers that predate it.
  { key: "X-Frame-Options", value: "DENY" },
  { key: "Cross-Origin-Opener-Policy", value: "same-origin" },
  {
    key: "Permissions-Policy",
    value: "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
  },
];

export interface HeaderRule {
  readonly source: string;
  readonly headers: readonly HeaderEntry[];
}

/**
 * Header rules for next.config.ts, in order (Next.js lets a later rule
 * override a header an earlier one set).
 *
 * A public report URL is a capability: the share id in its path is the only
 * thing protecting it. `no-referrer` stops the browser from sending that URL
 * to any site a visitor follows a link to (`strict-origin-when-cross-origin`
 * already strips the path cross-site; this also covers same-site and http).
 */
export function headerRules(): HeaderRule[] {
  return [
    { source: "/:path*", headers: [...SECURITY_HEADERS] },
    { source: "/r/:path*", headers: [{ key: "Referrer-Policy", value: "no-referrer" }] },
  ];
}

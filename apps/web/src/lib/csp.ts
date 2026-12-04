/**
 * Content-Security-Policy for the dashboard, built per request with a fresh
 * nonce (see src/middleware.ts).
 *
 * Why a nonce: Next.js streams its bootstrap and RSC payload as inline
 * <script> tags. Without a nonce the only way to let those run is
 * 'unsafe-inline', which would also let any injected <script> run and makes
 * the CSP worthless against XSS. With a nonce, only tags carrying this
 * response's random value execute; Next.js reads the nonce from the request's
 * CSP header and stamps it on every script it renders.
 *
 * Why 'strict-dynamic': scripts that a trusted (nonced) script loads, such as
 * Next.js's route chunks, are trusted in turn, so the policy needs no host
 * allow-list (allow-lists are routinely bypassable via JSONP/CDN gadgets).
 * 'self' stays as a fallback for browsers without CSP3; browsers that know
 * 'strict-dynamic' ignore it.
 */

/** Request header carrying the nonce to server components that need it. */
export const NONCE_HEADER = "x-nonce";
export const CSP_HEADER = "Content-Security-Policy";

/** 128 bits, the minimum the CSP spec recommends for a nonce. */
const NONCE_BYTES = 16;

/** base64 (not base64url): the CSP grammar's nonce-source is base64-value. */
const NONCE_PATTERN = /^[A-Za-z0-9+/]{22}==$/;

/** Fresh random nonce from the Web Crypto CSPRNG (works in the Edge runtime). */
export function generateNonce(): string {
  const bytes = new Uint8Array(NONCE_BYTES);
  crypto.getRandomValues(bytes);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

export function isValidNonce(value: string): boolean {
  return NONCE_PATTERN.test(value);
}

export interface CspOptions {
  readonly nonce: string;
  /**
   * `next dev` evaluates code for Fast Refresh and injects CSS through inline
   * <style> tags, so development needs 'unsafe-eval' and inline styles.
   * Never true for `next build` / `next start`.
   */
  readonly development?: boolean;
}

/** Directives in a fixed order, so the header is stable and easy to diff. */
export function cspDirectives({ nonce, development = false }: CspOptions): [string, string[]][] {
  if (!isValidNonce(nonce)) {
    // A malformed nonce would silently produce a policy that blocks the app
    // (or, if attacker-influenced, one that breaks out of the directive).
    throw new TypeError("CSP nonce must be 16 random bytes in base64");
  }
  const n = `'nonce-${nonce}'`;
  return [
    ["default-src", ["'self'"]],
    ["script-src", ["'self'", n, "'strict-dynamic'", ...(development ? ["'unsafe-eval'"] : [])]],
    ["style-src", ["'self'", development ? "'unsafe-inline'" : n]],
    ["img-src", ["'self'", "data:"]],
    ["font-src", ["'self'"]],
    // The browser only talks to its own origin; /api/* is proxied server-side.
    ["connect-src", ["'self'", ...(development ? ["ws:"] : [])]],
    ["object-src", ["'none'"]],
    ["base-uri", ["'self'"]],
    ["form-action", ["'self'"]],
    ["frame-ancestors", ["'none'"]],
  ];
}

export function buildCsp(options: CspOptions): string {
  return cspDirectives(options)
    .map(([name, sources]) => `${name} ${sources.join(" ")}`)
    .join("; ");
}

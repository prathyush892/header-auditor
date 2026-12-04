/**
 * Security response headers for the API, set by @fastify/helmet plus the one
 * header helmet doesn't cover (Permissions-Policy).
 *
 * The API only ever returns JSON (and the SVG grade badge), never HTML a
 * browser would run, so the policy can be as strict as possible: no source is
 * allowed to load anything, nothing may frame it, and nothing may submit a
 * form to it. These values are what the self-audit (roadmap step 24) grades,
 * and `API_SECURITY_HEADERS` is the single place the expected values live, so
 * tests compare responses against it instead of repeating strings.
 */
import helmet, { type FastifyHelmetOptions } from "@fastify/helmet";
import type { FastifyInstance } from "fastify";

/** Two years, the value the HSTS preload list asks for. */
export const HSTS_MAX_AGE_SECONDS = 63_072_000;

/** Browser features the API never needs; denied for every origin. */
export const API_PERMISSIONS_POLICY =
  "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()";

export const HELMET_OPTIONS: FastifyHelmetOptions = {
  global: true,
  // No nonces: nothing the API serves runs scripts or styles.
  enableCSPNonces: false,
  contentSecurityPolicy: {
    // Helmet's defaults are written for HTML pages (script-src 'self', …).
    // Start from nothing instead and allow nothing.
    useDefaults: false,
    directives: {
      defaultSrc: ["'none'"],
      baseUri: ["'none'"],
      formAction: ["'none'"],
      frameAncestors: ["'none'"],
    },
  },
  crossOriginOpenerPolicy: { policy: "same-origin" },
  // Same-origin by default; the embeddable badge route opts out per response.
  crossOriginResourcePolicy: { policy: "same-origin" },
  // Off by default in helmet 8 too; spelled out so a reader doesn't wonder.
  crossOriginEmbedderPolicy: false,
  referrerPolicy: { policy: "no-referrer" },
  // Browsers ignore HSTS on plain-http responses (RFC 6797 §8.1), so sending
  // it unconditionally is safe in local development and correct behind TLS.
  // No `preload`: that is a commitment for the whole registrable domain and
  // belongs to whoever owns it, not to an app default.
  strictTransportSecurity: { maxAge: HSTS_MAX_AGE_SECONDS, includeSubDomains: true },
  xFrameOptions: { action: "deny" },
};

/**
 * Every header the API sets for security, lower-cased, with its exact value.
 * Helmet also sends a few legacy headers (X-DNS-Prefetch-Control, …); they
 * are harmless and left out of this list on purpose, since they aren't graded.
 */
export const API_SECURITY_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  "content-security-policy":
    "default-src 'none';base-uri 'none';form-action 'none';frame-ancestors 'none'",
  "cross-origin-opener-policy": "same-origin",
  "cross-origin-resource-policy": "same-origin",
  "permissions-policy": API_PERMISSIONS_POLICY,
  "referrer-policy": "no-referrer",
  "strict-transport-security": `max-age=${String(HSTS_MAX_AGE_SECONDS)}; includeSubDomains`,
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
});

/** Registers helmet and the extra headers on every response, errors and 404s included. */
export async function registerSecurityHeaders(app: FastifyInstance): Promise<void> {
  await app.register(helmet, HELMET_OPTIONS);
  app.addHook("onRequest", async (_request, reply) => {
    void reply.header("permissions-policy", API_PERMISSIONS_POLICY);
  });
}

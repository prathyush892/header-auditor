/**
 * Validation for alert targets and the webhook signing secret.
 *
 * A webhook URL is where the *worker* will send a POST, so it gets the same
 * first-pass SSRF filter as a site URL (no IP literals, localhost or
 * special-use names) plus https only: the payload is signed but not
 * encrypted, and it names the site and its weaknesses. As with sites, this is
 * the cheap check that gives the user a clear 400; the real control is the
 * worker's connect-time address check, which also sees DNS answers.
 */
import { randomBytes } from "node:crypto";

import { hostProblem, type SiteUrlOptions } from "../sites/url.js";

export const WEBHOOK_URL_MAX_LENGTH = 2_048;
export const WEBHOOK_SECRET_BYTES = 32;
/** base64url of 32 bytes, without padding (the database CHECK matches this). */
export const WEBHOOK_SECRET_LENGTH = 43;

export type WebhookUrlResult =
  { readonly ok: true; readonly value: string } | { readonly ok: false; readonly reason: string };

function invalid(reason: string): WebhookUrlResult {
  return { ok: false, reason };
}

/** Validates a webhook URL and returns its canonical `href`. */
export function normalizeWebhookUrl(raw: string, options: SiteUrlOptions = {}): WebhookUrlResult {
  const input = raw.trim();
  if (input.length === 0) return invalid("is required");
  if (input.length > WEBHOOK_URL_MAX_LENGTH) return invalid("is too long");
  // eslint-disable-next-line no-control-regex
  if (/[\u0000- \u007f]/.test(input)) {
    return invalid("must not contain spaces or control characters");
  }
  let url: URL;
  try {
    url = new URL(input);
  } catch {
    return invalid("must be an absolute URL");
  }
  if (url.protocol !== "https:") return invalid("must use https");
  if (url.username !== "" || url.password !== "") return invalid("must not contain credentials");
  if (url.hash !== "" || input.endsWith("#")) return invalid("must not contain a fragment");
  const host = url.hostname.endsWith(".") ? url.hostname.slice(0, -1) : url.hostname;
  const problem = hostProblem(host, options);
  if (problem !== undefined) return invalid(problem);
  if (url.href.length > WEBHOOK_URL_MAX_LENGTH) return invalid("is too long");
  return { ok: true, value: url.href };
}

/** A fresh HMAC key for one webhook rule. */
export function generateWebhookSecret(): string {
  return randomBytes(WEBHOOK_SECRET_BYTES).toString("base64url");
}

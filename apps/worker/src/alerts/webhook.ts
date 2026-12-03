/**
 * Webhook delivery: one signed HTTPS POST per alert.
 *
 * The target URL was typed by a user, so this is an outbound request to an
 * address we don't control, i.e. the same SSRF problem the scanner has. It
 * goes through the same defences from @header-auditor/core:
 *
 * - `validateTarget` refuses non-http(s) schemes, credentials in the URL and
 *   private IP literals before any connection;
 * - `createGuardedLookup` checks every address the hostname resolves to *at
 *   connect time*, so DNS rebinding can't swap in 127.0.0.1 or 169.254.x.x
 *   after a check passed.
 *
 * On top of that: https only, redirects are not followed (a 3xx counts as a
 * failure, so a public URL can't bounce us to an internal one), a hard
 * timeout, and the response body is discarded unread: the receiver's
 * answer is never stored or logged, only its status code.
 *
 * Signature (Stripe-style, so receivers can reject forgeries and replays):
 *
 *   X-Header-Auditor-Signature: t=<unix seconds>,v1=<hex HMAC-SHA256(secret, "<t>.<raw body>")>
 */
import { createHmac, timingSafeEqual } from "node:crypto";

import {
  createGuardedLookup,
  isScanError,
  isTlsFailure,
  type LookupOutcome,
  normalizeCaOption,
  parseAllowList,
  type Resolver,
  systemResolver,
  validateTarget,
} from "@header-auditor/core";
import { Agent, request } from "undici";

export const SIGNATURE_HEADER = "x-header-auditor-signature";
export const EVENT_HEADER = "x-header-auditor-event";
export const DELIVERY_HEADER = "x-header-auditor-delivery";
export const WEBHOOK_USER_AGENT = "header-auditor-alerts/1";
/** Receivers should refuse signatures older than this (replay window). */
export const SIGNATURE_TOLERANCE_SECONDS = 300;

export interface WebhookOptions {
  readonly timeoutMs: number;
  /** Allow private/loopback receivers (dev and tests only; refused in production by config). */
  readonly allowPrivate: boolean;
  /** Tests inject a fixture resolver. */
  readonly resolver?: Resolver;
  /** PEM CA(s) to trust instead of the system roots (tests with a local TLS server). */
  readonly ca?: string | readonly string[];
}

export interface WebhookRequest {
  readonly url: string;
  readonly secret: string;
  readonly event: string;
  readonly deliveryId: string;
  /** The exact bytes that are signed and sent. */
  readonly body: string;
  readonly now: Date;
}

export type DeliveryResult = { readonly ok: true } | { readonly ok: false; readonly error: string };

/** Fixed, user-safe reasons, shown in the dashboard. Never a response body or stack. */
export const WEBHOOK_ERRORS = {
  invalidUrl: "The webhook URL is not a valid https URL.",
  blocked: "The webhook host resolves to a private or reserved address, which is not allowed.",
  dns: "The webhook host name could not be resolved.",
  timeout: "The webhook did not answer in time.",
  tls: "A secure connection to the webhook could not be established.",
  network: "The webhook could not be reached.",
  redirect: "The webhook answered with a redirect, which is not followed.",
} as const;

export function httpStatusError(status: number): string {
  return `The webhook answered with HTTP ${String(status)}.`;
}

export function signPayload(secret: string, timestamp: number, body: string): string {
  return createHmac("sha256", secret)
    .update(`${String(timestamp)}.${body}`)
    .digest("hex");
}

export function signatureHeader(secret: string, now: Date, body: string): string {
  const t = Math.floor(now.getTime() / 1_000);
  return `t=${String(t)},v1=${signPayload(secret, t, body)}`;
}

/**
 * What a receiver does (and what the tests use): parse the header, refuse
 * stale timestamps, recompute the HMAC and compare in constant time.
 */
export function verifySignature(
  secret: string,
  header: string,
  body: string,
  now: Date,
  toleranceSeconds = SIGNATURE_TOLERANCE_SECONDS,
): boolean {
  const parts = new Map(
    header.split(",").map((part) => {
      const index = part.indexOf("=");
      return [part.slice(0, index).trim(), part.slice(index + 1).trim()] as const;
    }),
  );
  const t = Number(parts.get("t"));
  const v1 = parts.get("v1") ?? "";
  if (!Number.isInteger(t) || !/^[0-9a-f]{64}$/.test(v1)) return false;
  if (Math.abs(now.getTime() / 1_000 - t) > toleranceSeconds) return false;
  const expected = Buffer.from(signPayload(secret, t, body), "hex");
  return timingSafeEqual(expected, Buffer.from(v1, "hex"));
}

function errorCode(error: unknown): string {
  const code = (error as { code?: unknown } | null)?.code;
  return typeof code === "string" ? code : "";
}

function networkError(error: unknown, outcome: LookupOutcome, timedOut: boolean): string {
  if (outcome.blocked !== undefined) return WEBHOOK_ERRORS.blocked;
  if (outcome.dnsError !== undefined) return WEBHOOK_ERRORS.dns;
  const code = errorCode(error);
  if (timedOut || code.includes("TIMEOUT") || code === "ABORT_ERR") return WEBHOOK_ERRORS.timeout;
  if (isTlsFailure(error)) return WEBHOOK_ERRORS.tls;
  return WEBHOOK_ERRORS.network;
}

/** Sends one webhook. Never throws for a receiver problem; returns why it failed. */
export async function sendWebhook(
  webhook: WebhookRequest,
  options: WebhookOptions,
): Promise<DeliveryResult> {
  const policy = { allowPrivate: options.allowPrivate, allowList: parseAllowList([]) };
  let url: URL;
  try {
    url = validateTarget(webhook.url, policy);
  } catch (error) {
    if (isScanError(error) && error.code === "BLOCKED_ADDRESS") {
      return { ok: false, error: WEBHOOK_ERRORS.blocked };
    }
    return { ok: false, error: WEBHOOK_ERRORS.invalidUrl };
  }
  if (url.protocol !== "https:") return { ok: false, error: WEBHOOK_ERRORS.invalidUrl };

  const outcome: LookupOutcome = {};
  const agent = new Agent({
    connect: {
      lookup: createGuardedLookup(options.resolver ?? systemResolver, policy, outcome),
      ...(options.ca === undefined ? {} : { ca: normalizeCaOption(options.ca) }),
    },
    connectTimeout: options.timeoutMs,
    headersTimeout: options.timeoutMs,
    bodyTimeout: options.timeoutMs,
  });
  const deadline = AbortSignal.timeout(options.timeoutMs);
  try {
    const response = await request(url, {
      method: "POST",
      dispatcher: agent,
      signal: deadline,
      headers: {
        "content-type": "application/json; charset=utf-8",
        "user-agent": WEBHOOK_USER_AGENT,
        [EVENT_HEADER]: webhook.event,
        [DELIVERY_HEADER]: webhook.deliveryId,
        [SIGNATURE_HEADER]: signatureHeader(webhook.secret, webhook.now, webhook.body),
      },
      body: webhook.body,
    });
    // Read nothing from the receiver: release the socket and keep only the status.
    await response.body.dump({ limit: 64 * 1024 }).catch(() => undefined);
    const status = response.statusCode;
    if (status >= 200 && status < 300) return { ok: true };
    if (status >= 300 && status < 400) return { ok: false, error: WEBHOOK_ERRORS.redirect };
    return { ok: false, error: httpStatusError(status) };
  } catch (error) {
    return { ok: false, error: networkError(error, outcome, deadline.aborted) };
  } finally {
    await agent.close().catch(() => undefined);
  }
}

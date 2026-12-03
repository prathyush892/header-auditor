/**
 * Webhook delivery against a local HTTPS receiver on 127.0.0.1. The receiver
 * has a certificate for hooks.test from a throwaway CA, and a fixture
 * resolver maps hooks.test to 127.0.0.1, so the full path (guarded DNS
 * lookup, TLS verification, signing) runs with no traffic leaving the host.
 */
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";

import {
  DELIVERY_HEADER,
  EVENT_HEADER,
  httpStatusError,
  sendWebhook,
  SIGNATURE_HEADER,
  signatureHeader,
  verifySignature,
  WEBHOOK_ERRORS,
  WEBHOOK_USER_AGENT,
  type WebhookOptions,
  type WebhookRequest,
} from "../src/alerts/webhook.js";
import { TestPki } from "./helpers/core.js";
import { startWebhookReceiver, type WebhookReceiver } from "./helpers/receivers.js";

const SECRET = "AbcdefghijklmnopqrstuvwxyzABCDEFGHIJ-_01234";
const NOW = new Date("2026-12-02T12:00:00.000Z");

let receiver: WebhookReceiver;
let ca: string;

const loopback = (hostname: string) =>
  Promise.resolve(hostname === "hooks.test" ? [{ address: "127.0.0.1", family: 4 as const }] : []);

beforeAll(async () => {
  const pki = new TestPki();
  const root = pki.createCa();
  ca = root.cert;
  receiver = await startWebhookReceiver(
    pki.issue({ commonName: "hooks.test", sans: ["DNS:hooks.test"], issuer: root }),
  );
});

afterAll(async () => {
  await receiver.close();
});

beforeEach(() => {
  receiver.received.length = 0;
  receiver.respond = () => ({ status: 204 });
});

function options(overrides: Partial<WebhookOptions> = {}): WebhookOptions {
  return { timeoutMs: 3_000, allowPrivate: true, resolver: loopback, ca, ...overrides };
}

function hook(path = "/hook", overrides: Partial<WebhookRequest> = {}): WebhookRequest {
  return {
    url: `https://hooks.test:${String(receiver.port)}${path}`,
    secret: SECRET,
    event: "grade_drop",
    deliveryId: "0b9d6c3e-6a0f-4c5e-9f51-3f0b3f2c9a10",
    body: JSON.stringify({ type: "grade_drop", site: { name: "Shop" } }),
    now: NOW,
    ...overrides,
  };
}

describe("signatures", () => {
  const body = '{"a":1}';

  it("round-trips, and rejects a wrong secret, a changed body or a stale timestamp", () => {
    const header = signatureHeader(SECRET, NOW, body);
    expect(header).toMatch(/^t=\d+,v1=[0-9a-f]{64}$/);
    expect(verifySignature(SECRET, header, body, NOW)).toBe(true);
    expect(verifySignature(`${SECRET.slice(1)}x`, header, body, NOW)).toBe(false);
    expect(verifySignature(SECRET, header, '{"a":2}', NOW)).toBe(false);
    expect(verifySignature(SECRET, header, body, new Date(NOW.getTime() + 301_000))).toBe(false);
    expect(verifySignature(SECRET, header, body, new Date(NOW.getTime() + 299_000))).toBe(true);
  });

  it("rejects malformed headers", () => {
    for (const bad of ["", "t=1", "v1=abc", "t=x,v1=" + "0".repeat(64), "t=1,v1=zz"]) {
      expect(verifySignature(SECRET, bad, body, NOW)).toBe(false);
    }
  });

  it("binds the timestamp into the MAC (no swapping t to replay)", () => {
    const header = signatureHeader(SECRET, NOW, body);
    const later = Math.floor(NOW.getTime() / 1_000) + 100;
    const forged = header.replace(/^t=\d+/, `t=${String(later)}`);
    expect(verifySignature(SECRET, forged, body, new Date(later * 1_000))).toBe(false);
  });
});

describe("sendWebhook", () => {
  it("uses documented header names", () => {
    expect([EVENT_HEADER, DELIVERY_HEADER, SIGNATURE_HEADER]).toEqual([
      "x-header-auditor-event",
      "x-header-auditor-delivery",
      "x-header-auditor-signature",
    ]);
  });

  it("POSTs the exact body with event, delivery and signature headers", async () => {
    const request = hook("/services/T1?x=1");
    expect(await sendWebhook(request, options())).toEqual({ ok: true });
    const [got] = receiver.received;
    expect(got?.method).toBe("POST");
    expect(got?.path).toBe("/services/T1?x=1");
    expect(got?.body).toBe(request.body);
    expect(got?.headers["content-type"]).toBe("application/json; charset=utf-8");
    expect(got?.headers["user-agent"]).toBe(WEBHOOK_USER_AGENT);
    expect(got?.headers["x-header-auditor-event"]).toBe("grade_drop");
    expect(got?.headers["x-header-auditor-delivery"]).toBe(request.deliveryId);
    const signature = got?.headers["x-header-auditor-signature"];
    expect(typeof signature).toBe("string");
    expect(verifySignature(SECRET, String(signature), got?.body ?? "", NOW)).toBe(true);
  });

  it("reports a non-2xx answer by status only", async () => {
    receiver.respond = () => ({ status: 500 });
    expect(await sendWebhook(hook(), options())).toEqual({
      ok: false,
      error: httpStatusError(500),
    });
  });

  it("does not follow redirects", async () => {
    receiver.respond = (path) =>
      path === "/hook"
        ? { status: 307, headers: { location: `https://hooks.test:${String(receiver.port)}/next` } }
        : { status: 204 };
    expect(await sendWebhook(hook(), options())).toEqual({
      ok: false,
      error: WEBHOOK_ERRORS.redirect,
    });
    expect(receiver.received.map((r) => r.path)).toEqual(["/hook"]);
  });

  it("gives up after the timeout", async () => {
    receiver.respond = () => ({ status: 204, delayMs: 2_000 });
    const started = Date.now();
    expect(await sendWebhook(hook(), options({ timeoutMs: 1_000 }))).toEqual({
      ok: false,
      error: WEBHOOK_ERRORS.timeout,
    });
    expect(Date.now() - started).toBeLessThan(1_900);
  });

  it("blocks a host that resolves to a private address unless private targets are allowed", async () => {
    expect(await sendWebhook(hook(), options({ allowPrivate: false }))).toEqual({
      ok: false,
      error: WEBHOOK_ERRORS.blocked,
    });
    expect(receiver.received).toHaveLength(0);
  });

  it("blocks private IP literals before connecting", async () => {
    const literal = hook("/hook", { url: `https://127.0.0.1:${String(receiver.port)}/hook` });
    expect(await sendWebhook(literal, options({ allowPrivate: false }))).toEqual({
      ok: false,
      error: WEBHOOK_ERRORS.blocked,
    });
    const metadata = hook("/x", { url: "https://169.254.169.254/latest/meta-data/" });
    expect(await sendWebhook(metadata, options({ allowPrivate: false }))).toEqual({
      ok: false,
      error: WEBHOOK_ERRORS.blocked,
    });
    expect(receiver.received).toHaveLength(0);
  });

  it("refuses http and malformed URLs", async () => {
    for (const url of [
      `http://hooks.test:${String(receiver.port)}/hook`,
      "not a url",
      "file:///etc/passwd",
      "https://user:pw@hooks.test/hook",
    ]) {
      expect(await sendWebhook(hook("/", { url }), options())).toEqual({
        ok: false,
        error: WEBHOOK_ERRORS.invalidUrl,
      });
    }
    expect(receiver.received).toHaveLength(0);
  });

  it("fails closed on an untrusted certificate", async () => {
    const other = new TestPki().createCa().cert;
    expect(await sendWebhook(hook(), options({ ca: other }))).toEqual({
      ok: false,
      error: WEBHOOK_ERRORS.tls,
    });
  });

  it("reports names that don't resolve", async () => {
    const unknown = hook("/", { url: `https://nowhere.test:${String(receiver.port)}/` });
    expect(await sendWebhook(unknown, options())).toEqual({ ok: false, error: WEBHOOK_ERRORS.dns });
  });
});

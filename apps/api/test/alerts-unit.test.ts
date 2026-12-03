/** Webhook URL validation, secret generation and the public rule shape. */
import { describe, expect, it } from "vitest";

import { toPublicAlertRule } from "../src/alerts/routes.js";
import type { AlertRuleRecord } from "../src/alerts/store.js";
import {
  generateWebhookSecret,
  normalizeWebhookUrl,
  WEBHOOK_SECRET_LENGTH,
  WEBHOOK_URL_MAX_LENGTH,
} from "../src/alerts/target.js";

describe("normalizeWebhookUrl", () => {
  it("accepts an https URL and keeps its path and query", () => {
    expect(normalizeWebhookUrl(" https://Hooks.Example.com/services/T1/B2?x=1 ")).toEqual({
      ok: true,
      value: "https://hooks.example.com/services/T1/B2?x=1",
    });
  });

  it.each([
    ["", "is required"],
    ["   ", "is required"],
    ["http://hooks.example.com/a", "must use https"],
    ["ftp://hooks.example.com/a", "must use https"],
    ["hooks.example.com/a", "must be an absolute URL"],
    ["https://user:pw@hooks.example.com/a", "must not contain credentials"],
    ["https://hooks.example.com/a#frag", "must not contain a fragment"],
    ["https://hooks.example.com/a b", "must not contain spaces or control characters"],
    ["https://hooks.example.com/a\nb", "must not contain spaces or control characters"],
    ["https://127.0.0.1/hook", "must use a domain name, not an IP address"],
    ["https://[::1]/hook", "must use a domain name, not an IP address"],
    ["https://localhost/hook", "must use a fully qualified domain name"],
    ["https://hooks.internal/hook", "must be a public domain name"],
    ["https://metadata.google.internal/x", "must be a public domain name"],
    ["https://0x7f000001/hook", "must use a domain name, not an IP address"],
  ])("rejects %j (%s)", (input, reason) => {
    expect(normalizeWebhookUrl(input)).toEqual({ ok: false, reason });
  });

  it("rejects URLs over the length limit", () => {
    const long = `https://hooks.example.com/${"a".repeat(WEBHOOK_URL_MAX_LENGTH)}`;
    expect(normalizeWebhookUrl(long)).toEqual({ ok: false, reason: "is too long" });
  });

  it("allows local receivers only when private targets are allowed (dev/e2e)", () => {
    expect(
      normalizeWebhookUrl("https://127.0.0.1:8443/hook", { allowPrivateTargets: true }),
    ).toEqual({ ok: true, value: "https://127.0.0.1:8443/hook" });
    // https stays mandatory even then: the database refuses anything else.
    expect(normalizeWebhookUrl("http://127.0.0.1/hook", { allowPrivateTargets: true })).toEqual({
      ok: false,
      reason: "must use https",
    });
  });
});

describe("generateWebhookSecret", () => {
  it("returns 43 base64url characters, different every time", () => {
    const secrets = new Set(Array.from({ length: 50 }, () => generateWebhookSecret()));
    expect(secrets.size).toBe(50);
    for (const secret of secrets) {
      expect(secret).toHaveLength(WEBHOOK_SECRET_LENGTH);
      expect(secret).toMatch(/^[A-Za-z0-9_-]{43}$/);
    }
  });
});

describe("toPublicAlertRule", () => {
  const base: AlertRuleRecord = {
    id: "11111111-1111-4111-8111-111111111111",
    siteId: "22222222-2222-4222-8222-222222222222",
    kind: "CERT_EXPIRY",
    channel: "WEBHOOK",
    target: "https://hooks.example.com/x",
    certExpiryDays: 14,
    enabled: true,
    webhookSecret: "s".repeat(43),
    lastTriggeredAt: null,
    createdAt: new Date("2026-12-02T10:00:00.000Z"),
    updatedAt: new Date("2026-12-02T10:00:00.000Z"),
    lastDelivery: null,
  };

  it("lower-cases enums, formats dates and leaves out the site id", () => {
    const rule = toPublicAlertRule({
      ...base,
      lastTriggeredAt: new Date("2026-12-02T11:00:00.000Z"),
      lastDelivery: {
        status: "FAILED",
        error: "The webhook answered with HTTP 500.",
        createdAt: new Date("2026-12-02T11:00:00.000Z"),
        sentAt: null,
      },
    });
    expect(rule).toEqual({
      id: base.id,
      kind: "cert_expiry",
      channel: "webhook",
      target: base.target,
      certExpiryDays: 14,
      enabled: true,
      webhookSecret: base.webhookSecret,
      lastTriggeredAt: "2026-12-02T11:00:00.000Z",
      createdAt: "2026-12-02T10:00:00.000Z",
      updatedAt: "2026-12-02T10:00:00.000Z",
      lastDelivery: {
        status: "failed",
        error: "The webhook answered with HTTP 500.",
        at: "2026-12-02T11:00:00.000Z",
        sentAt: null,
      },
    });
    expect(Object.keys(rule)).not.toContain("siteId");
  });
});

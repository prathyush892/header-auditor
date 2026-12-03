/** Alert content: the webhook JSON and the plain-text email. */
import { describe, expect, it } from "vitest";

import type { PlannedAlert } from "../src/alerts/evaluate.js";
import { cleanText, emailContent, webhookPayload } from "../src/alerts/message.js";

const SITE = { id: "site-1", name: "Shop", url: "https://shop.example.com" };
const AT = new Date("2026-12-02T12:00:00.000Z");

const DROP: PlannedAlert = {
  rule: {
    id: "r1",
    kind: "GRADE_DROP",
    channel: "WEBHOOK",
    target: "https://hooks.example.com/x",
    certExpiryDays: null,
    webhookSecret: "s".repeat(43),
  },
  dedupeKey: "grade-drop:scan-2",
  event: {
    type: "grade_drop",
    current: { scanId: "scan-2", grade: "D", score: 55 },
    previous: { scanId: "scan-1", grade: "B", score: 82 },
  },
};

function cert(daysLeft: number, expired: boolean): PlannedAlert {
  return {
    rule: { ...DROP.rule, id: "r2", kind: "CERT_EXPIRY", certExpiryDays: 14 },
    dedupeKey: "cert-expiry:2026-12-09T00:00:00.000Z",
    event: {
      type: "cert_expiry",
      scanId: "scan-2",
      certificate: {
        validTo: new Date("2026-12-09T00:00:00.000Z"),
        subjectCommonName: "shop.example.com",
        issuer: "Example CA",
      },
      daysLeft,
      expired,
    },
  };
}

describe("webhookPayload", () => {
  it("describes a grade drop", () => {
    expect(webhookPayload(SITE, DROP, "d-1", AT)).toEqual({
      version: 1,
      deliveryId: "d-1",
      type: "grade_drop",
      occurredAt: "2026-12-02T12:00:00.000Z",
      site: SITE,
      scan: { id: "scan-2", grade: "D", score: 55 },
      previous: { scanId: "scan-1", grade: "B", score: 82 },
    });
  });

  it("describes a certificate warning", () => {
    expect(webhookPayload(SITE, cert(6, false), "d-2", AT)).toMatchObject({
      type: "cert_expiry",
      scan: { id: "scan-2" },
      certificate: {
        validTo: "2026-12-09T00:00:00.000Z",
        daysLeft: 6,
        expired: false,
        subjectCommonName: "shop.example.com",
        issuer: "Example CA",
      },
    });
  });

  it("never includes the rule's target or secret", () => {
    const json = JSON.stringify(webhookPayload(SITE, DROP, "d-1", AT));
    expect(json).not.toContain("hooks.example.com");
    expect(json).not.toContain("s".repeat(43));
  });
});

describe("emailContent", () => {
  it("writes a grade-drop subject and body", () => {
    const mail = emailContent(SITE, DROP);
    expect(mail.subject).toBe("[header-auditor] Shop: grade dropped from B to D");
    expect(mail.text).toContain("The latest scan of https://shop.example.com graded D (55/100).");
    expect(mail.text).toContain("The previous scan graded B (82/100).");
  });

  it("writes certificate subjects for soon, one day and expired", () => {
    expect(emailContent(SITE, cert(6, false)).subject).toBe(
      "[header-auditor] Shop: TLS certificate expires in 6 days",
    );
    expect(emailContent(SITE, cert(1, false)).subject).toBe(
      "[header-auditor] Shop: TLS certificate expires in 1 day",
    );
    expect(emailContent(SITE, cert(-1, true)).subject).toBe(
      "[header-auditor] Shop: TLS certificate has expired",
    );
    expect(emailContent(SITE, cert(6, false)).text).toContain("Issuer: Example CA");
  });

  it("can't be used for header injection through the site name", () => {
    const mail = emailContent({ ...SITE, name: "Shop\r\nBcc: victim@example.com" }, DROP);
    expect(mail.subject).not.toMatch(/[\r\n]/);
    expect(mail.subject).toBe(
      "[header-auditor] Shop Bcc: victim@example.com: grade dropped from B to D",
    );
  });
});

describe("cleanText", () => {
  it("strips control characters, collapses whitespace and caps the length", () => {
    expect(cleanText("  a\u0000b\tc  d\u007f ")).toBe("a b c d");
    expect(cleanText("x".repeat(500))).toHaveLength(100);
  });
});

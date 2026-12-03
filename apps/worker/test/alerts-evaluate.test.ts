/** When a rule fires, and with which dedupe key. Pure functions, no I/O. */
import { describe, expect, it } from "vitest";

import {
  type AlertRule,
  daysUntil,
  isGradeDrop,
  planAlerts,
  type ScanOutcome,
} from "../src/alerts/evaluate.js";
import type { Grade } from "../src/store.js";

const NOW = new Date("2026-12-02T12:00:00.000Z");
const DAY = 86_400_000;

const DROP: AlertRule = {
  id: "rule-drop",
  kind: "GRADE_DROP",
  channel: "EMAIL",
  target: "owner@example.test",
  certExpiryDays: null,
  webhookSecret: null,
};

const CERT: AlertRule = {
  id: "rule-cert",
  kind: "CERT_EXPIRY",
  channel: "WEBHOOK",
  target: "https://hooks.example.com/x",
  certExpiryDays: 14,
  webhookSecret: "s".repeat(43),
};

function outcome(current: Grade, previous: Grade | null, validTo: Date | null = null): ScanOutcome {
  return {
    current: { scanId: "scan-2", grade: current, score: 50, finishedAt: NOW },
    previous: previous === null ? null : { scanId: "scan-1", grade: previous, score: 80 },
    certificate:
      validTo === null ? null : { validTo, subjectCommonName: "shop.test", issuer: "Test CA" },
  };
}

describe("isGradeDrop", () => {
  it.each([
    ["A", "B", true],
    ["B", "F", true],
    ["D", "F", true],
    ["A", "A", false],
    ["B", "A", false],
    ["F", "D", false],
  ] as const)("%s -> %s is a drop: %s", (previous, current, expected) => {
    expect(isGradeDrop(previous, current)).toBe(expected);
  });
});

describe("daysUntil", () => {
  it("rounds down to whole days and goes negative once expired", () => {
    expect(daysUntil(new Date(NOW.getTime() + 1.5 * DAY), NOW)).toBe(1);
    expect(daysUntil(new Date(NOW.getTime() + 14 * DAY), NOW)).toBe(14);
    expect(daysUntil(new Date(NOW.getTime() + 1), NOW)).toBe(0);
    expect(daysUntil(new Date(NOW.getTime() - 1), NOW)).toBe(-1);
  });
});

describe("planAlerts: grade drop", () => {
  it("fires when the grade gets worse, keyed by the scan", () => {
    expect(planAlerts([DROP], outcome("C", "A"), NOW)).toEqual([
      {
        rule: DROP,
        dedupeKey: "grade-drop:scan-2",
        event: {
          type: "grade_drop",
          current: { scanId: "scan-2", grade: "C", score: 50 },
          previous: { scanId: "scan-1", grade: "A", score: 80 },
        },
      },
    ]);
  });

  it("stays quiet for the first scan, an equal grade or an improvement", () => {
    expect(planAlerts([DROP], outcome("F", null), NOW)).toEqual([]);
    expect(planAlerts([DROP], outcome("B", "B"), NOW)).toEqual([]);
    expect(planAlerts([DROP], outcome("A", "C"), NOW)).toEqual([]);
  });
});

describe("planAlerts: certificate expiry", () => {
  const at = (days: number) => new Date(NOW.getTime() + days * DAY);

  it("fires inside the window, keyed by the certificate's expiry", () => {
    const validTo = at(10);
    const [planned] = planAlerts([CERT], outcome("A", "A", validTo), NOW);
    expect(planned?.dedupeKey).toBe(`cert-expiry:${validTo.toISOString()}`);
    expect(planned?.event).toMatchObject({
      type: "cert_expiry",
      scanId: "scan-2",
      daysLeft: 10,
      expired: false,
    });
  });

  it("includes the boundary day and stays quiet outside the window", () => {
    expect(planAlerts([CERT], outcome("A", "A", at(14)), NOW)).toHaveLength(1);
    expect(planAlerts([CERT], outcome("A", "A", new Date(at(14).getTime() + 1)), NOW)).toEqual([]);
    expect(planAlerts([CERT], outcome("A", "A", at(90)), NOW)).toEqual([]);
  });

  it("reports an already-expired certificate", () => {
    const [planned] = planAlerts([CERT], outcome("F", "A", at(-2)), NOW);
    expect(planned?.event).toMatchObject({ expired: true, daysLeft: -2 });
  });

  it("needs a certificate: http sites and failed TLS probes never fire", () => {
    expect(planAlerts([CERT], outcome("A", "A", null), NOW)).toEqual([]);
    expect(planAlerts([CERT], outcome("A", "A", new Date(Number.NaN)), NOW)).toEqual([]);
  });

  it("gives a re-scan of the same certificate the same key", () => {
    const validTo = at(5);
    const first = planAlerts([CERT], outcome("A", "A", validTo), NOW);
    const nextDay = planAlerts([CERT], outcome("A", "A", validTo), new Date(NOW.getTime() + DAY));
    expect(nextDay[0]?.dedupeKey).toBe(first[0]?.dedupeKey);
  });
});

it("evaluates every rule independently, in rule order", () => {
  const planned = planAlerts([CERT, DROP], outcome("D", "B", new Date(NOW.getTime() + DAY)), NOW);
  expect(planned.map((p) => p.rule.id)).toEqual(["rule-cert", "rule-drop"]);
});

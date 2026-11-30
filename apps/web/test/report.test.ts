import { describe, expect, it } from "vitest";

import type { Scan, ScanFinding } from "@/lib/api";
import {
  activeScan,
  countBySeverity,
  gradeTone,
  groupFindings,
  isScanActive,
  issueSummary,
  POLL_MAX_ATTEMPTS,
  POLL_MAX_MS,
  pointsLost,
  pollDelay,
  scanDuration,
  severityOf,
} from "@/lib/report";

function finding(overrides: Partial<ScanFinding> = {}): ScanFinding {
  return {
    category: "headers",
    check: "X-Content-Type-Options",
    status: "fail",
    detail: "Header missing.",
    weight: 10,
    score: 0,
    recommendation: "Add nosniff.",
    ...overrides,
  };
}

const SCAN: Scan = {
  id: "7c1d2e3f-4a5b-4c6d-8e9f-0a1b2c3d4e5f",
  siteId: "0b9f4c8e-3f7a-4c2e-9a1d-5e6f7a8b9c0d",
  status: "succeeded",
  trigger: "manual",
  requestedUrl: "https://www.example.com",
  finalUrl: "https://www.example.com/",
  httpStatus: 200,
  score: 80,
  grade: "B",
  engineVersion: "0.0.0",
  error: null,
  createdAt: "2026-11-29T10:00:00.000Z",
  startedAt: "2026-11-29T10:00:01.000Z",
  finishedAt: "2026-11-29T10:00:13.300Z",
};

describe("severityOf", () => {
  it.each([
    ["fail", 25, "high"],
    ["fail", 15, "high"],
    ["fail", 14, "medium"],
    ["fail", 5, "medium"],
    ["warn", 25, "low"],
    ["info", 0, "info"],
    ["pass", 20, "passed"],
  ] as const)("%s with weight %i is %s", (status, weight, expected) => {
    expect(severityOf({ status, weight })).toBe(expected);
  });
});

describe("pointsLost", () => {
  it("is weight minus score, never negative", () => {
    expect(pointsLost({ weight: 20, score: 15 })).toBe(5);
    expect(pointsLost({ weight: 0, score: 0 })).toBe(0);
  });
});

describe("groupFindings", () => {
  const findings = [
    finding({ check: "Referrer-Policy", status: "pass", score: 10 }),
    finding({ check: "Permissions-Policy", status: "warn", score: 0 }),
    finding({ check: "Strict-Transport-Security", weight: 20 }),
    finding({ check: "Cookie flags", status: "warn", score: 7 }),
    finding({ check: "Info", status: "info", weight: 0 }),
    finding({ check: "Content-Security-Policy", weight: 25 }),
    finding({ check: "Cross-Origin-Opener-Policy", weight: 5 }),
    finding({ check: "X-Content-Type-Options" }),
  ];

  it("orders groups worst first and drops empty ones", () => {
    expect(groupFindings(findings).map((g) => g.severity)).toEqual([
      "high",
      "medium",
      "low",
      "info",
      "passed",
    ]);
    expect(groupFindings([finding({ status: "pass", score: 10 })]).map((g) => g.label)).toEqual([
      "Passed",
    ]);
    expect(groupFindings([])).toEqual([]);
  });

  it("puts the costliest finding first and keeps engine order on ties", () => {
    const groups = groupFindings(findings);
    expect(groups[0]?.findings.map((f) => f.check)).toEqual([
      "Content-Security-Policy",
      "Strict-Transport-Security",
    ]);
    expect(groups[1]?.findings.map((f) => f.check)).toEqual([
      "X-Content-Type-Options",
      "Cross-Origin-Opener-Policy",
    ]);
    expect(groups[2]?.findings.map((f) => f.check)).toEqual(["Permissions-Policy", "Cookie flags"]);
  });

  it("keeps each finding's engine position as its index", () => {
    const high = groupFindings(findings)[0]?.findings ?? [];
    expect(high.map((f) => f.index)).toEqual([5, 2]);
  });

  it("does not mutate its input", () => {
    const copy = structuredClone(findings);
    groupFindings(findings);
    expect(findings).toEqual(copy);
  });
});

describe("summary", () => {
  it("counts by severity and only calls warn/fail issues", () => {
    const counts = countBySeverity([
      finding({ weight: 20 }),
      finding({ status: "warn" }),
      finding({ status: "warn" }),
      finding({ status: "info", weight: 0 }),
      finding({ status: "pass", score: 10 }),
    ]);
    expect(counts).toEqual({ high: 1, medium: 0, low: 2, info: 1, passed: 1 });
    expect(issueSummary(counts)).toBe("3 issues to fix");
    expect(issueSummary({ ...counts, high: 0, low: 1 })).toBe("1 issue to fix");
    expect(issueSummary({ high: 0, medium: 0, low: 0, info: 4, passed: 9 })).toBe(
      "No issues found",
    );
  });
});

describe("gradeTone", () => {
  it.each([
    ["A", "good"],
    ["B", "fair"],
    ["C", "poor"],
    ["D", "bad"],
    ["F", "bad"],
    [null, "none"],
  ] as const)("%s → %s", (grade, tone) => {
    expect(gradeTone(grade)).toBe(tone);
  });
});

describe("polling", () => {
  it("is active only while queued or running", () => {
    expect(isScanActive({ status: "queued" })).toBe(true);
    expect(isScanActive({ status: "running" })).toBe(true);
    expect(isScanActive({ status: "succeeded" })).toBe(false);
    expect(isScanActive({ status: "failed" })).toBe(false);
  });

  it("backs off from 1 s to a 10 s ceiling, then gives up", () => {
    expect([0, 1, 2, 3, 4, 5].map(pollDelay)).toEqual([1000, 2000, 4000, 8000, 10000, 10000]);
    expect(pollDelay(POLL_MAX_ATTEMPTS - 1)).toBe(POLL_MAX_MS);
    expect(pollDelay(POLL_MAX_ATTEMPTS)).toBeNull();
    let total = 0;
    for (let i = 0; i < POLL_MAX_ATTEMPTS; i += 1) total += pollDelay(i) ?? 0;
    // Long enough to outlast a scan, short enough that a forgotten tab stops.
    expect(total).toBeGreaterThan(4 * 60_000);
    expect(total).toBeLessThan(6 * 60_000);
  });

  it("rejects nonsense attempts", () => {
    expect(() => pollDelay(-1)).toThrow(RangeError);
    expect(() => pollDelay(0.5)).toThrow(RangeError);
  });
});

describe("scanDuration", () => {
  it("formats seconds and minutes", () => {
    expect(scanDuration(SCAN)).toBe("12.3 s");
    expect(
      scanDuration({ startedAt: SCAN.startedAt, finishedAt: "2026-11-29T10:02:06.000Z" }),
    ).toBe("2 min 5 s");
  });

  it("is null when unfinished or inconsistent", () => {
    expect(scanDuration({ startedAt: null, finishedAt: null })).toBeNull();
    expect(scanDuration({ startedAt: SCAN.startedAt, finishedAt: null })).toBeNull();
    expect(scanDuration({ startedAt: SCAN.finishedAt, finishedAt: SCAN.startedAt })).toBeNull();
  });
});

describe("activeScan", () => {
  it("is the newest scan when it is still running", () => {
    const running = { ...SCAN, status: "running" as const };
    expect(activeScan([running, SCAN])).toBe(running);
    expect(activeScan([SCAN, running])).toBeNull();
    expect(activeScan([])).toBeNull();
  });
});

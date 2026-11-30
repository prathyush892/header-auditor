import { describe, expect, it } from "vitest";

import type { ScanDetail, ScanFinding } from "@/lib/api";
import {
  classifyChange,
  diffHeadline,
  diffScans,
  formatDelta,
  indexFindings,
  ScanDiffError,
  stateLabel,
} from "@/lib/scan-diff";

const SITE = "0b9f4c8e-3f7a-4c2e-9a1d-5e6f7a8b9c0d";

function finding(overrides: Partial<ScanFinding> = {}): ScanFinding {
  return {
    category: "headers",
    check: "X-Content-Type-Options",
    status: "pass",
    detail: "nosniff",
    weight: 10,
    score: 10,
    recommendation: "Add nosniff.",
    ...overrides,
  };
}

function scan(
  id: string,
  createdAt: string,
  findings: ScanFinding[],
  overrides: Partial<ScanDetail> = {},
): ScanDetail {
  return {
    id,
    siteId: SITE,
    status: "succeeded",
    trigger: "manual",
    requestedUrl: "https://www.example.com",
    finalUrl: "https://www.example.com/",
    httpStatus: 200,
    score: 80,
    grade: "B",
    engineVersion: "1.0.0",
    error: null,
    createdAt,
    startedAt: createdAt,
    finishedAt: createdAt,
    report: {},
    findings,
    ...overrides,
  };
}

const OLD_ID = "11111111-1111-4111-8111-111111111111";
const NEW_ID = "22222222-2222-4222-8222-222222222222";

describe("classifyChange", () => {
  it.each([
    ["pass → fail", finding(), finding({ status: "fail", score: 0 }), "worse"],
    ["fail → pass", finding({ status: "fail", score: 0 }), finding(), "better"],
    [
      "warn losing more points",
      finding({ status: "warn", score: 7 }),
      finding({ status: "warn", score: 3 }),
      "worse",
    ],
    // Same points lost: the status breaks the tie.
    [
      "warn → fail at equal cost",
      finding({ status: "warn", weight: 0, score: 0 }),
      finding({ status: "fail", weight: 0, score: 0 }),
      "worse",
    ],
    [
      "fail → warn at equal cost",
      finding({ status: "fail", weight: 0, score: 0 }),
      finding({ status: "warn", weight: 0, score: 0 }),
      "better",
    ],
    ["detail only", finding({ detail: "a" }), finding({ detail: "b" }), "changed"],
    ["identical", finding(), finding(), "unchanged"],
    ["new failing check", null, finding({ status: "fail", score: 0 }), "worse"],
    ["new passing check", null, finding(), "unchanged"],
    ["dropped failing check", finding({ status: "fail", score: 0 }), null, "better"],
    ["new info finding", null, finding({ status: "info", weight: 0, score: 0 }), "unchanged"],
  ] as const)("%s is %s", (_name, before, after, expected) => {
    expect(classifyChange(before, after)).toBe(expected);
  });
});

describe("indexFindings", () => {
  it("matches repeated checks by occurrence and keeps categories apart", () => {
    const map = indexFindings([
      finding({ check: "Cookie", detail: "first" }),
      finding({ check: "Cookie", detail: "second" }),
      finding({ check: "Cookie", category: "tls", detail: "tls" }),
    ]);
    expect(map.size).toBe(3);
    expect([...map.values()].map((f) => f.detail)).toEqual(["first", "second", "tls"]);
  });

  it("doesn't confuse a check named like a prototype key", () => {
    const map = indexFindings([finding({ check: "__proto__" }), finding({ check: "constructor" })]);
    expect(map.size).toBe(2);
  });
});

describe("diffScans", () => {
  const older = scan(
    OLD_ID,
    "2026-11-01T10:00:00.000Z",
    [
      finding({ check: "Strict-Transport-Security", weight: 20, score: 20 }),
      finding({ check: "Content-Security-Policy", weight: 25, score: 0, status: "fail" }),
      finding({ check: "Referrer-Policy", weight: 10, score: 10 }),
      finding({ check: "Server", status: "warn", weight: 5, score: 3, detail: "nginx/1.25.2" }),
      finding({ check: "Legacy check", status: "fail", weight: 5, score: 0 }),
    ],
    { score: 70, grade: "C" },
  );
  const newer = scan(
    NEW_ID,
    "2026-11-02T10:00:00.000Z",
    [
      finding({ check: "Strict-Transport-Security", weight: 20, score: 0, status: "fail" }),
      finding({ check: "Content-Security-Policy", weight: 25, score: 25 }),
      finding({ check: "Referrer-Policy", weight: 10, score: 5, status: "warn" }),
      finding({ check: "Server", status: "warn", weight: 5, score: 3, detail: "nginx/1.25.3" }),
      finding({ check: "Brand new check", status: "fail", weight: 5, score: 0 }),
    ],
    { score: 62, grade: "C" },
  );

  it("sorts changes into worse / better / changed / unchanged", () => {
    const diff = diffScans(older, newer);
    expect(diff.swapped).toBe(false);
    expect(diff.worse.map((c) => [c.check, c.pointsDelta])).toEqual([
      ["Strict-Transport-Security", 20],
      ["Referrer-Policy", 5],
      ["Brand new check", 5],
    ]);
    expect(diff.better.map((c) => [c.check, c.pointsDelta])).toEqual([
      ["Content-Security-Policy", -25],
      ["Legacy check", -5],
    ]);
    expect(diff.changed.map((c) => c.check)).toEqual(["Server"]);
    expect(diff.unchanged).toEqual([]);
    expect(diff.scoreDelta).toBe(-8);
    expect(diff.gradeDirection).toBe("same");
    expect(diff.engineChanged).toBe(false);
    const added = diff.worse.find((c) => c.check === "Brand new check");
    expect(added?.before).toBeNull();
    const dropped = diff.better.find((c) => c.check === "Legacy check");
    expect(dropped?.after).toBeNull();
  });

  it("puts the older scan first whatever the argument order", () => {
    const diff = diffScans(newer, older);
    expect(diff.swapped).toBe(true);
    expect(diff.from.id).toBe(OLD_ID);
    expect(diff.to.id).toBe(NEW_ID);
    expect(diff.worse[0]?.check).toBe("Strict-Transport-Security");
  });

  it("breaks a createdAt tie by id", () => {
    const at = "2026-11-01T10:00:00.000Z";
    const diff = diffScans(scan(NEW_ID, at, []), scan(OLD_ID, at, []));
    expect(diff.from.id).toBe(OLD_ID);
  });

  it("reports grade direction and engine changes", () => {
    const up = diffScans(
      scan(OLD_ID, "2026-11-01T00:00:00Z", [], { grade: "D", score: 45 }),
      scan(NEW_ID, "2026-11-02T00:00:00Z", [], { grade: "A", score: 95, engineVersion: "1.1.0" }),
    );
    expect(up.gradeDirection).toBe("up");
    expect(up.scoreDelta).toBe(50);
    expect(up.engineChanged).toBe(true);
    const down = diffScans(
      scan(OLD_ID, "2026-11-01T00:00:00Z", [], { grade: "A", score: 95 }),
      scan(NEW_ID, "2026-11-02T00:00:00Z", [], { grade: "F", score: 10 }),
    );
    expect(down.gradeDirection).toBe("down");
  });

  it("refuses scans that can't be compared", () => {
    const ok = scan(OLD_ID, "2026-11-01T00:00:00Z", []);
    expect(() => diffScans(ok, ok)).toThrow(ScanDiffError);
    expect(() =>
      diffScans(ok, scan(NEW_ID, "2026-11-02T00:00:00Z", [], { siteId: OLD_ID })),
    ).toThrow(/different sites/);
    expect(() =>
      diffScans(ok, scan(NEW_ID, "2026-11-02T00:00:00Z", [], { status: "failed", score: null })),
    ).toThrow(/finished/);
    expect(() =>
      diffScans(ok, scan(NEW_ID, "2026-11-02T00:00:00Z", [], { status: "running", score: null })),
    ).toThrow(/finished/);
  });
});

describe("formatting", () => {
  it("formats deltas with real signs", () => {
    expect(formatDelta(5)).toBe("+5");
    expect(formatDelta(-3)).toBe("−3");
    expect(formatDelta(0)).toBe("±0");
  });

  it("writes a headline", () => {
    const none = { worse: [], better: [], scoreDelta: 0 };
    expect(diffHeadline(none)).toBe("No change in any graded check");
    const change = {
      key: "k",
      category: "headers",
      check: "c",
      kind: "worse",
      before: null,
      after: null,
      pointsDelta: 1,
    } as const;
    expect(diffHeadline({ worse: [change], better: [], scoreDelta: -4 })).toBe(
      "1 check got worse (score −4)",
    );
    expect(diffHeadline({ worse: [change, change], better: [change], scoreDelta: 2 })).toBe(
      "2 checks got worse, 1 improved (score +2)",
    );
  });

  it("labels states", () => {
    expect(stateLabel(null)).toBe("Not checked");
    expect(stateLabel(finding({ status: "warn" }))).toBe("Warning");
    expect(stateLabel(finding({ status: "fail" }))).toBe("Fail");
    expect(stateLabel(finding({ status: "info" }))).toBe("Info");
    expect(stateLabel(finding())).toBe("Pass");
  });
});

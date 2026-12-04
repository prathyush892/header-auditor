import { buildReport, makeFinding, Status, type Finding } from "@header-auditor/core";
import { describe, expect, it } from "vitest";

import { DEFAULT_POLICY, evaluateReport, isGrade, meetsGrade } from "../src/policy.js";

function finding(check: string, status: Status, weight: number, score: number): Finding {
  return makeFinding({ check, status, detail: `${check} detail`, weight, score });
}

const PERFECT = [finding("A", Status.Pass, 50, 50), finding("B", Status.Pass, 50, 50)];

describe("meetsGrade", () => {
  it.each([
    ["A", "A", true],
    ["A", "B", true],
    ["B", "A", false],
    ["F", "D", false],
    ["D", "F", true],
  ] as const)("%s meets %s → %s", (actual, minimum, expected) => {
    expect(meetsGrade(actual, minimum)).toBe(expected);
  });
});

describe("isGrade", () => {
  it("knows the five letters and nothing else", () => {
    expect(["A", "B", "C", "D", "F"].every(isGrade)).toBe(true);
    expect(isGrade("E")).toBe(false);
    expect(isGrade("a")).toBe(false);
  });
});

describe("evaluateReport", () => {
  it("passes a perfect page", () => {
    expect(evaluateReport(buildReport("http://127.0.0.1/", 200, PERFECT))).toEqual([]);
  });

  it("requires an A by default", () => {
    expect(DEFAULT_POLICY.minGrade).toBe("A");
    const report = buildReport("http://127.0.0.1/", 200, [
      finding("A", Status.Pass, 50, 50),
      finding("B", Status.Warn, 50, 30),
    ]);
    expect(report.grade).toBe("B");
    expect(evaluateReport(report)).toEqual(["grade B (80/100) is below the required A"]);
  });

  it("fails an A that hides a failing check, unless told not to", () => {
    const findings = [
      ...Array.from({ length: 19 }, (_v, i) => finding(`ok${String(i)}`, Status.Pass, 10, 10)),
      finding("X-Frame-Options", Status.Fail, 10, 0),
    ];
    const report = buildReport("http://127.0.0.1/", 200, findings);
    expect(report.grade).toBe("A");
    expect(evaluateReport(report)).toEqual(["X-Frame-Options: X-Frame-Options detail"]);
    expect(evaluateReport(report, { minGrade: "A", failOnFailedCheck: false })).toEqual([]);
  });

  it("never passes a 5xx page, however good its headers", () => {
    expect(evaluateReport(buildReport("http://127.0.0.1/", 503, PERFECT))).toEqual([
      "HTTP 503: the page itself is failing",
    ]);
  });

  it("accepts a 404 (an intentional not-found page is still a page)", () => {
    expect(evaluateReport(buildReport("http://127.0.0.1/", 404, PERFECT))).toEqual([]);
  });
});

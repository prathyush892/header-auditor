import { describe, expect, it } from "vitest";

import type { VulnException } from "../src/exceptions.js";
import { meetsThreshold } from "../src/finding.js";
import { dedupe, evaluate, type GatePolicy } from "../src/policy.js";
import { makeFinding } from "./helpers.js";

const NOW = new Date("2026-12-04T12:00:00Z");
const REASON = "reviewed: not reachable from any request path in this app";

function policy(overrides: Partial<GatePolicy> = {}): GatePolicy {
  return { failOn: "high", ignoreUnfixed: false, exceptions: [], now: NOW, ...overrides };
}

function exception(id: string, expires = "2027-01-01", pkg?: string): VulnException {
  return { id, reason: REASON, expires, ...(pkg === undefined ? {} : { package: pkg }) };
}

describe("meetsThreshold", () => {
  it.each([
    ["critical", "high", true],
    ["high", "high", true],
    ["medium", "high", false],
    ["low", "low", true],
    ["unknown", "high", true],
    ["unknown", "critical", false],
    ["unknown", "medium", true],
  ] as const)("%s at --fail-on %s → %s", (severity, threshold, expected) => {
    expect(meetsThreshold(severity, threshold)).toBe(expected);
  });
});

describe("evaluate", () => {
  it("passes with no findings", () => {
    const result = evaluate([], policy());
    expect(result.passed).toBe(true);
    expect(result.blocking).toEqual([]);
  });

  it("blocks at or above the threshold and lists the rest as below", () => {
    const high = makeFinding({ id: "GHSA-high", severity: "high" });
    const medium = makeFinding({ id: "GHSA-med", severity: "medium" });
    const result = evaluate([medium, high], policy());
    expect(result.passed).toBe(false);
    expect(result.blocking).toEqual([high]);
    expect(result.belowThreshold).toEqual([medium]);
  });

  it("fails closed on unknown severity (pip-audit) at the default threshold", () => {
    const result = evaluate([makeFinding({ source: "pip-audit", severity: "unknown" })], policy());
    expect(result.passed).toBe(false);
  });

  it("a stricter threshold blocks more", () => {
    const medium = makeFinding({ severity: "medium" });
    expect(evaluate([medium], policy({ failOn: "medium" })).passed).toBe(false);
    expect(evaluate([medium], policy({ failOn: "critical" })).passed).toBe(true);
  });

  it("--ignore-unfixed moves unfixable findings out of blocking, but not fixable ones", () => {
    const unfixable = makeFinding({ id: "CVE-1", severity: "critical", fixedIn: null });
    const fixable = makeFinding({ id: "CVE-2", severity: "high" });
    const result = evaluate([unfixable, fixable], policy({ ignoreUnfixed: true }));
    expect(result.unfixed).toEqual([unfixable]);
    expect(result.blocking).toEqual([fixable]);
    expect(evaluate([unfixable], policy()).passed).toBe(false);
  });

  it("an unexpired exception accepts the finding (by alias too)", () => {
    const finding = makeFinding();
    const accepting = exception("CVE-2026-200001");
    const result = evaluate([finding], policy({ exceptions: [accepting] }));
    expect(result.passed).toBe(true);
    expect(result.accepted).toEqual([{ finding, exception: accepting }]);
    expect(result.unusedExceptions).toEqual([]);
  });

  it("an expired exception stops suppressing and is reported", () => {
    const stale = exception("GHSA-aaaa-bbbb-cccc", "2026-12-03");
    const result = evaluate([makeFinding()], policy({ exceptions: [stale] }));
    expect(result.passed).toBe(false);
    expect(result.expiredExceptions).toEqual([stale]);
    expect(result.accepted).toEqual([]);
  });

  it("reports exceptions that matched nothing so they can be removed", () => {
    const unused = exception("GHSA-gone");
    const result = evaluate([], policy({ exceptions: [unused] }));
    expect(result.passed).toBe(true);
    expect(result.unusedExceptions).toEqual([unused]);
  });

  it("an exception for another package does not apply", () => {
    const other = exception("GHSA-aaaa-bbbb-cccc", "2027-01-01", "different-package");
    expect(evaluate([makeFinding()], policy({ exceptions: [other] })).passed).toBe(false);
  });

  it("an exception on a below-threshold finding counts as used", () => {
    const low = makeFinding({ severity: "low" });
    const accepting = exception("GHSA-aaaa-bbbb-cccc");
    const result = evaluate([low], policy({ exceptions: [accepting] }));
    expect(result.accepted).toHaveLength(1);
    expect(result.unusedExceptions).toEqual([]);
  });

  it("orders blocking findings most severe first", () => {
    const result = evaluate(
      [
        makeFinding({ id: "A", severity: "high", package: "b" }),
        makeFinding({ id: "B", severity: "critical", package: "z" }),
        makeFinding({ id: "C", severity: "high", package: "a" }),
      ],
      policy(),
    );
    expect(result.blocking.map((f) => f.id)).toEqual(["B", "C", "A"]);
  });
});

describe("dedupe", () => {
  it("drops exact repeats but keeps other versions and locations", () => {
    const one = makeFinding();
    expect(dedupe([one, { ...one }])).toHaveLength(1);
    expect(dedupe([one, makeFinding({ version: "1.0.0" })])).toHaveLength(2);
    expect(dedupe([one, makeFinding({ location: "elsewhere" })])).toHaveLength(2);
  });
});

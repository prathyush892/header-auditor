/**
 * The pass/fail rule for one audited page. Pure: takes a graded report and
 * returns the reasons it falls short (empty = pass).
 */
import { Status, type Grade, type Report } from "@header-auditor/core";

/** Best first. */
export const GRADES: readonly Grade[] = ["A", "B", "C", "D", "F"];

export function isGrade(value: string): value is Grade {
  return (GRADES as readonly string[]).includes(value);
}

/** True when `actual` is `minimum` or better. */
export function meetsGrade(actual: Grade, minimum: Grade): boolean {
  return GRADES.indexOf(actual) <= GRADES.indexOf(minimum);
}

export interface AuditPolicy {
  /** Lowest acceptable grade. The roadmap asks for A. */
  readonly minGrade: Grade;
  /**
   * Also fail on any individual check with status FAIL, even when the overall
   * grade is good enough. An A can hide one missing header (an A starts at
   * 90/100), and the point of a self-audit is that we fix those too.
   */
  readonly failOnFailedCheck: boolean;
}

export const DEFAULT_POLICY: AuditPolicy = Object.freeze({
  minGrade: "A",
  failOnFailedCheck: true,
});

/**
 * Why a report doesn't meet the policy. A 5xx page is never a pass: if the
 * app is broken, "its error page has good headers" is not what we're testing.
 */
export function evaluateReport(report: Report, policy: AuditPolicy = DEFAULT_POLICY): string[] {
  const problems: string[] = [];
  if (report.statusCode >= 500) {
    problems.push(`HTTP ${String(report.statusCode)}: the page itself is failing`);
  }
  if (!meetsGrade(report.grade, policy.minGrade)) {
    problems.push(
      `grade ${report.grade} (${String(report.score)}/100) is below the required ${policy.minGrade}`,
    );
  }
  if (policy.failOnFailedCheck) {
    for (const finding of report.findings) {
      if (finding.status === Status.Fail) problems.push(`${finding.check}: ${finding.detail}`);
    }
  }
  return problems;
}

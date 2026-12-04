/** Human-readable and JSON renderings of an audit run. */
import { Status } from "@header-auditor/core";

import { outcomePassed, type TargetOutcome } from "./audit.js";

export function formatOutcome(outcome: TargetOutcome): string {
  if (outcome.kind === "error") return `ERROR ${outcome.url}\n      ${outcome.error}`;
  const { report } = outcome;
  const verdict = outcomePassed(outcome) ? "PASS " : "FAIL ";
  const lines = [
    `${verdict} ${outcome.url}  grade ${report.grade} (${String(report.score)}/100), HTTP ${String(report.statusCode)}`,
  ];
  if (report.url !== outcome.url) lines.push(`      final URL ${report.url}`);
  for (const problem of outcome.problems) lines.push(`      - ${problem}`);
  // Warnings don't fail the gate, but they're what to fix next.
  for (const f of report.findings) {
    if (f.status === Status.Warn) lines.push(`      warn ${f.check}: ${f.detail}`);
  }
  return lines.join("\n");
}

export function formatSummary(outcomes: readonly TargetOutcome[]): string {
  const passed = outcomes.filter(outcomePassed).length;
  const total = outcomes.length;
  return passed === total
    ? `self-audit passed: ${String(total)}/${String(total)} targets meet the policy`
    : `self-audit FAILED: ${String(total - passed)} of ${String(total)} targets fall short`;
}

export interface JsonOutcome {
  readonly url: string;
  readonly passed: boolean;
  readonly grade?: string;
  readonly score?: number;
  readonly statusCode?: number;
  readonly problems: readonly string[];
}

export function toJson(outcomes: readonly TargetOutcome[]): {
  passed: boolean;
  targets: JsonOutcome[];
} {
  const targets = outcomes.map((o): JsonOutcome => {
    if (o.kind === "error") return { url: o.url, passed: false, problems: [o.error] };
    return {
      url: o.url,
      passed: outcomePassed(o),
      grade: o.report.grade,
      score: o.report.score,
      statusCode: o.report.statusCode,
      problems: o.problems,
    };
  });
  return { passed: targets.every((t) => t.passed), targets };
}

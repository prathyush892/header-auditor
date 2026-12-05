import type { VulnFinding } from "./finding.js";
import type { GatePolicy, GateResult } from "./policy.js";

function describe(finding: VulnFinding): string {
  const fix = finding.fixedIn === null ? "no fix yet" : `fix: ${finding.fixedIn}`;
  const title = finding.title === "" ? "" : `  ${finding.title}`;
  return (
    `${finding.severity.padEnd(8)} ${finding.package}@${finding.version}  ${finding.id}  (${fix})${title}\n` +
    `           at ${finding.location} [${finding.source}]`
  );
}

export function formatText(result: GateResult, policy: GatePolicy): string[] {
  const lines: string[] = [];
  for (const finding of result.blocking) lines.push(`BLOCKING   ${describe(finding)}`);
  for (const { finding, exception } of result.accepted) {
    lines.push(`accepted   ${describe(finding)}`);
    lines.push(`           until ${exception.expires}: ${exception.reason}`);
  }
  for (const finding of result.unfixed) lines.push(`no-fix     ${describe(finding)}`);
  for (const finding of result.belowThreshold) lines.push(`below      ${describe(finding)}`);
  for (const exception of result.expiredExceptions) {
    lines.push(
      `warning: exception for ${exception.id} expired on ${exception.expires} and no longer applies; re-review or remove it`,
    );
  }
  for (const exception of result.unusedExceptions) {
    lines.push(
      `warning: exception for ${exception.id} matched no finding; the risk is gone, remove it`,
    );
  }
  const verdict = result.passed ? "passed" : "FAILED";
  lines.push(
    `vuln-gate ${verdict}: ${String(result.blocking.length)} blocking, ` +
      `${String(result.accepted.length)} accepted, ` +
      `${String(result.unfixed.length)} without a fix (ignored), ` +
      `${String(result.belowThreshold.length)} below ${policy.failOn}`,
  );
  return lines;
}

export function toJson(result: GateResult, policy: GatePolicy): Record<string, unknown> {
  return {
    passed: result.passed,
    policy: { failOn: policy.failOn, ignoreUnfixed: policy.ignoreUnfixed },
    blocking: result.blocking,
    accepted: result.accepted.map(({ finding, exception }) => ({ ...finding, exception })),
    unfixed: result.unfixed,
    belowThreshold: result.belowThreshold,
    expiredExceptions: result.expiredExceptions,
    unusedExceptions: result.unusedExceptions,
  };
}

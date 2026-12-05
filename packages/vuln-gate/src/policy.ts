/**
 * The gate itself: sort every finding into exactly one bucket and decide.
 *
 *   accepted        matches an unexpired exception
 *   below threshold less severe than --fail-on
 *   no fix yet      at/above threshold, no fixed release, --ignore-unfixed set
 *   blocking        everything else; any blocking finding fails the gate
 */
import { compareFindings, meetsThreshold, type Threshold, type VulnFinding } from "./finding.js";
import { exceptionMatches, isExpired, type VulnException } from "./exceptions.js";

export interface GatePolicy {
  readonly failOn: Threshold;
  /** Don't block on findings that have no fixed release to upgrade to. */
  readonly ignoreUnfixed: boolean;
  readonly exceptions: readonly VulnException[];
  readonly now: Date;
}

export const DEFAULT_FAIL_ON: Threshold = "high";

export interface AcceptedFinding {
  readonly finding: VulnFinding;
  readonly exception: VulnException;
}

export interface GateResult {
  readonly passed: boolean;
  readonly blocking: readonly VulnFinding[];
  readonly accepted: readonly AcceptedFinding[];
  readonly unfixed: readonly VulnFinding[];
  readonly belowThreshold: readonly VulnFinding[];
  /** Past their date; they no longer suppress anything. */
  readonly expiredExceptions: readonly VulnException[];
  /** Still valid but matched nothing: the risk is gone, delete the entry. */
  readonly unusedExceptions: readonly VulnException[];
}

function dedupeKey(finding: VulnFinding): string {
  return [finding.source, finding.id, finding.package, finding.version, finding.location].join(
    "\u0000",
  );
}

export function dedupe(findings: readonly VulnFinding[]): VulnFinding[] {
  const byKey = new Map<string, VulnFinding>();
  for (const finding of findings) {
    const key = dedupeKey(finding);
    if (!byKey.has(key)) byKey.set(key, finding);
  }
  return [...byKey.values()];
}

export function evaluate(findings: readonly VulnFinding[], policy: GatePolicy): GateResult {
  const active = policy.exceptions.filter((exception) => !isExpired(exception, policy.now));
  const expiredExceptions = policy.exceptions.filter((exception) =>
    isExpired(exception, policy.now),
  );
  const used = new Set<VulnException>();

  const blocking: VulnFinding[] = [];
  const accepted: AcceptedFinding[] = [];
  const unfixed: VulnFinding[] = [];
  const belowThreshold: VulnFinding[] = [];

  for (const finding of dedupe(findings).sort(compareFindings)) {
    const exception = active.find((candidate) => exceptionMatches(candidate, finding));
    if (exception !== undefined) {
      used.add(exception);
      accepted.push({ finding, exception });
    } else if (!meetsThreshold(finding.severity, policy.failOn)) {
      belowThreshold.push(finding);
    } else if (policy.ignoreUnfixed && finding.fixedIn === null) {
      unfixed.push(finding);
    } else {
      blocking.push(finding);
    }
  }

  return {
    passed: blocking.length === 0,
    blocking,
    accepted,
    unfixed,
    belowThreshold,
    expiredExceptions,
    unusedExceptions: active.filter((exception) => !used.has(exception)),
  };
}

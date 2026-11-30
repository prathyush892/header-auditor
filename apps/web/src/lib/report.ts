/**
 * Pure helpers for the scan report page: severity, grouping, summary counts,
 * grade styling and the polling schedule. No React, so it's unit-tested.
 *
 * The engine doesn't emit a severity. It emits a status (is this a problem?)
 * and a weight (how many of the grade's points the check is worth). Severity
 * is derived from both, here, in one place:
 *
 *   fail + weight >= 15  → high    (HSTS 20, CSP 25, clickjacking 15)
 *   fail                 → medium
 *   warn                 → low
 *   info                 → info    (not graded, weight 0)
 *   pass                 → passed
 */
import {
  ApiError,
  describeError,
  type FindingCategory,
  type Grade,
  type Scan,
  type ScanFinding,
  type ScanStatus,
} from "./api";

export const SEVERITIES = ["high", "medium", "low", "info", "passed"] as const;
export type Severity = (typeof SEVERITIES)[number];

/** A failed check worth at least this many points is high severity. */
export const HIGH_SEVERITY_MIN_WEIGHT = 15;

export function severityOf(finding: Pick<ScanFinding, "status" | "weight">): Severity {
  switch (finding.status) {
    case "fail":
      return finding.weight >= HIGH_SEVERITY_MIN_WEIGHT ? "high" : "medium";
    case "warn":
      return "low";
    case "info":
      return "info";
    case "pass":
      return "passed";
  }
}

export const SEVERITY_LABELS: Readonly<Record<Severity, string>> = {
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Informational",
  passed: "Passed",
};

export const CATEGORY_LABELS: Readonly<Record<FindingCategory, string>> = {
  headers: "Headers",
  tls: "TLS",
  content: "Content",
  dns: "DNS",
  well_known: "Well-known files",
};

/** Points this finding cost the grade. */
export function pointsLost(finding: Pick<ScanFinding, "weight" | "score">): number {
  return Math.max(0, finding.weight - finding.score);
}

export interface IndexedFinding extends ScanFinding {
  /** Position in the engine's output, a stable key and tie-breaker. */
  readonly index: number;
}

export interface FindingGroup {
  readonly severity: Severity;
  readonly label: string;
  readonly findings: readonly IndexedFinding[];
}

/**
 * Findings grouped by severity, worst group first, empty groups left out.
 * Inside a group the costliest finding comes first; ties keep engine order.
 */
export function groupFindings(findings: readonly ScanFinding[]): FindingGroup[] {
  const buckets = new Map<Severity, IndexedFinding[]>(SEVERITIES.map((s) => [s, []]));
  findings.forEach((finding, index) => {
    buckets.get(severityOf(finding))?.push({ ...finding, index });
  });
  const groups: FindingGroup[] = [];
  for (const severity of SEVERITIES) {
    const items = buckets.get(severity) ?? [];
    if (items.length === 0) continue;
    items.sort((a, b) => pointsLost(b) - pointsLost(a) || a.index - b.index);
    // eslint-disable-next-line security/detect-object-injection -- severity is a closed union
    groups.push({ severity, label: SEVERITY_LABELS[severity], findings: items });
  }
  return groups;
}

export type SeverityCounts = Readonly<Record<Severity, number>>;

export function countBySeverity(findings: readonly ScanFinding[]): SeverityCounts {
  const counts: Record<Severity, number> = { high: 0, medium: 0, low: 0, info: 0, passed: 0 };
  for (const finding of findings) counts[severityOf(finding)] += 1;
  return counts;
}

/** "3 issues to fix" / "No issues found"; info and passed findings aren't issues. */
export function issueSummary(counts: SeverityCounts): string {
  const issues = counts.high + counts.medium + counts.low;
  if (issues === 0) return "No issues found";
  return `${String(issues)} ${issues === 1 ? "issue" : "issues"} to fix`;
}

export type GradeTone = "good" | "fair" | "poor" | "bad" | "none";

export function gradeTone(grade: Grade | null): GradeTone {
  switch (grade) {
    case "A":
      return "good";
    case "B":
      return "fair";
    case "C":
      return "poor";
    case "D":
    case "F":
      return "bad";
    case null:
      return "none";
  }
}

export const SCAN_STATUS_LABELS: Readonly<Record<ScanStatus, string>> = {
  queued: "Queued",
  running: "Running",
  succeeded: "Finished",
  failed: "Failed",
};

/** Queued or running: the result may still change, so the page keeps polling. */
export function isScanActive(scan: Pick<Scan, "status">): boolean {
  return scan.status === "queued" || scan.status === "running";
}

/** First poll after 1 s, doubling to a 10 s ceiling. */
export const POLL_INITIAL_MS = 1_000;
export const POLL_MAX_MS = 10_000;
/** About five minutes of polling; the worker's own budget is shorter than that. */
export const POLL_MAX_ATTEMPTS = 35;

/**
 * Delay before poll number `attempt` (0-based), or null once the page should
 * stop and offer a manual refresh instead of polling forever.
 */
export function pollDelay(attempt: number): number | null {
  if (!Number.isInteger(attempt) || attempt < 0) {
    throw new RangeError("attempt must be a non-negative integer");
  }
  if (attempt >= POLL_MAX_ATTEMPTS) return null;
  // 2 ** attempt overflows nothing here: attempt < POLL_MAX_ATTEMPTS.
  return Math.min(POLL_MAX_MS, POLL_INITIAL_MS * 2 ** attempt);
}

/** "12.3 s" / "2 min 5 s"; null when the scan hasn't both started and finished. */
export function scanDuration(scan: Pick<Scan, "startedAt" | "finishedAt">): string | null {
  if (scan.startedAt === null || scan.finishedAt === null) return null;
  const ms = Date.parse(scan.finishedAt) - Date.parse(scan.startedAt);
  if (!Number.isFinite(ms) || ms < 0) return null;
  if (ms < 60_000) return `${(ms / 1_000).toFixed(1)} s`;
  const totalSeconds = Math.round(ms / 1_000);
  const minutes = Math.floor(totalSeconds / 60);
  return `${String(minutes)} min ${String(totalSeconds % 60)} s`;
}

/**
 * The scan a 409 SCAN_IN_PROGRESS refers to: the newest one, if it is active.
 * Only one scan per site can be active and nothing newer can be created while
 * it is, so it is always first in the newest-first history.
 */
export function activeScan(history: readonly Scan[]): Scan | null {
  const newest = history[0];
  return newest !== undefined && isScanActive(newest) ? newest : null;
}

/**
 * What "Scan now" shows when the API refuses. SCAN_IN_PROGRESS isn't here:
 * the UI follows the running scan instead of showing an error.
 */
export function startScanErrorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    switch (error.code) {
      case "SCAN_LIMIT_REACHED":
        return "You already have the maximum number of scans running. Try again when one finishes.";
      case "QUEUE_UNAVAILABLE":
        return "Scans can't be queued right now. Please try again in a minute.";
      case "SITE_NOT_FOUND":
        return "This site no longer exists.";
      default:
        break;
    }
  }
  return describeError(error);
}

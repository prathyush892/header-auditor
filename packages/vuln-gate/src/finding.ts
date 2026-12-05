/**
 * The common shape every scanner report is normalised into, so one policy
 * (and one exceptions file) covers npm, Python and container findings.
 */

/** Ordered from most to least severe. */
export const SEVERITIES = ["critical", "high", "medium", "low", "unknown"] as const;
export type Severity = (typeof SEVERITIES)[number];

/** Severities a user may pass to `--fail-on`. */
export const THRESHOLDS = ["critical", "high", "medium", "low"] as const;
export type Threshold = (typeof THRESHOLDS)[number];

export const SOURCES = ["pnpm-audit", "pip-audit", "trivy"] as const;
export type Source = (typeof SOURCES)[number];

export interface VulnFinding {
  readonly source: Source;
  /** Primary advisory id as the scanner reports it (GHSA-…, PYSEC-…, CVE-…). */
  readonly id: string;
  /** Other ids for the same advisory (CVE ↔ GHSA ↔ PYSEC). */
  readonly aliases: readonly string[];
  readonly package: string;
  readonly version: string;
  readonly severity: Severity;
  /** First fixed version(s), or null when no fix has been released. */
  readonly fixedIn: string | null;
  readonly title: string;
  /** Where it was found: a dependency path or an image/layer target. */
  readonly location: string;
  readonly url: string | null;
}

export function isThreshold(value: string): value is Threshold {
  return (THRESHOLDS as readonly string[]).includes(value);
}

/**
 * Rank used for threshold comparisons. `unknown` ranks with `high`: a scanner
 * that can't tell us how bad something is must not make it pass silently
 * (pip-audit, for one, reports no severity at all).
 */
const RANK: ReadonlyMap<Severity, number> = new Map<Severity, number>([
  ["critical", 4],
  ["high", 3],
  ["unknown", 3],
  ["medium", 2],
  ["low", 1],
]);

export function meetsThreshold(severity: Severity, threshold: Threshold): boolean {
  return (RANK.get(severity) ?? 0) >= (RANK.get(threshold) ?? 0);
}

/** All ids a finding is known by, upper-cased, for exception matching. */
export function findingIds(finding: VulnFinding): Set<string> {
  return new Set([finding.id, ...finding.aliases].map((id) => id.toUpperCase()));
}

/** Most severe first, then by package and id, so output is stable. */
export function compareFindings(a: VulnFinding, b: VulnFinding): number {
  return (
    SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) ||
    a.package.localeCompare(b.package) ||
    a.id.localeCompare(b.id) ||
    a.location.localeCompare(b.location)
  );
}

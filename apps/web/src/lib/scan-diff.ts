/**
 * Diff between two finished scans of the same site: "what got worse".
 *
 * Pure and React-free so every rule is unit-tested. Findings are matched by
 * (category, check), not by position: the engine may add a check between two
 * versions, which would shift every index after it. A check that appears more
 * than once in one scan is matched by occurrence (first with first, ...).
 *
 * A finding got worse when it costs more points than before. At equal points
 * (warn → fail on an unweighted check, or 0-weight info findings) the status
 * decides: pass/info < warn < fail. Only the detail text changing (a different
 * Server version string, say) is "changed", which the UI shows separately
 * from regressions so noise doesn't hide real problems.
 */
import type { FindingStatus, Grade, ScanDetail, ScanFinding } from "./api";
import { pointsLost } from "./report";

export const CHANGE_KINDS = ["worse", "better", "changed", "unchanged"] as const;
export type ChangeKind = (typeof CHANGE_KINDS)[number];

export interface FindingChange {
  /** Stable key: category, check and occurrence. */
  readonly key: string;
  readonly category: ScanFinding["category"];
  readonly check: string;
  readonly kind: ChangeKind;
  /** Null when the check didn't run in the older scan (new check). */
  readonly before: ScanFinding | null;
  /** Null when the check didn't run in the newer scan (dropped check). */
  readonly after: ScanFinding | null;
  /** Extra points lost in the newer scan; negative when it improved. */
  readonly pointsDelta: number;
}

export type GradeDirection = "up" | "down" | "same";

export interface ScanDiff {
  /** The older scan. */
  readonly from: ScanDetail;
  /** The newer scan. */
  readonly to: ScanDetail;
  /** True when the caller passed them newest-first and they were swapped. */
  readonly swapped: boolean;
  readonly scoreDelta: number;
  readonly gradeDirection: GradeDirection;
  /** Worst first: most points lost, then engine order of the newer scan. */
  readonly worse: readonly FindingChange[];
  /** Biggest improvement first. */
  readonly better: readonly FindingChange[];
  /** Same cost and status, different detail text. */
  readonly changed: readonly FindingChange[];
  readonly unchanged: readonly FindingChange[];
  /** The scans ran on different engine versions, so checks themselves may differ. */
  readonly engineChanged: boolean;
}

export class ScanDiffError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ScanDiffError";
  }
}

const STATUS_RANK: Readonly<Record<FindingStatus, number>> = {
  pass: 0,
  info: 0,
  warn: 1,
  fail: 2,
};

const GRADE_RANK: Readonly<Record<Grade, number>> = { A: 4, B: 3, C: 2, D: 1, F: 0 };

/** NUL can't appear in a check name the engine emits, so keys can't collide. */
function findingKey(finding: ScanFinding, occurrence: number): string {
  return `${finding.category}\u0000${finding.check}\u0000${String(occurrence)}`;
}

/** Findings keyed by (category, check, occurrence), in engine order. */
export function indexFindings(findings: readonly ScanFinding[]): Map<string, ScanFinding> {
  const seen = new Map<string, number>();
  const byKey = new Map<string, ScanFinding>();
  for (const finding of findings) {
    const base = findingKey(finding, 0);
    const occurrence = seen.get(base) ?? 0;
    seen.set(base, occurrence + 1);
    byKey.set(findingKey(finding, occurrence), finding);
  }
  return byKey;
}

/** Points lost and status rank of a missing finding: nothing lost, nothing wrong. */
const ABSENT = { lost: 0, rank: 0 } as const;

function cost(finding: ScanFinding | null): { lost: number; rank: number } {
  if (finding === null) return ABSENT;
  return { lost: pointsLost(finding), rank: STATUS_RANK[finding.status] };
}

export function classifyChange(before: ScanFinding | null, after: ScanFinding | null): ChangeKind {
  const a = cost(before);
  const b = cost(after);
  if (b.lost !== a.lost) return b.lost > a.lost ? "worse" : "better";
  if (b.rank !== a.rank) return b.rank > a.rank ? "worse" : "better";
  if (before === null || after === null) {
    // A check appearing or disappearing without costing anything isn't news.
    return "unchanged";
  }
  return before.detail === after.detail ? "unchanged" : "changed";
}

function gradeDirection(from: Grade | null, to: Grade | null): GradeDirection {
  if (from === null || to === null || from === to) return "same";
  // eslint-disable-next-line security/detect-object-injection -- Grade is a closed union
  return GRADE_RANK[to] > GRADE_RANK[from] ? "up" : "down";
}

/** Older first; ties on createdAt broken by id so the order is stable. */
function isNewer(a: ScanDetail, b: ScanDetail): boolean {
  const ta = Date.parse(a.createdAt);
  const tb = Date.parse(b.createdAt);
  return ta === tb ? a.id > b.id : ta > tb;
}

function checkComparable(a: ScanDetail, b: ScanDetail): void {
  if (a.siteId !== b.siteId) throw new ScanDiffError("Scans belong to different sites");
  if (a.id === b.id) throw new ScanDiffError("Pick two different scans");
  for (const scan of [a, b]) {
    if (scan.status !== "succeeded" || scan.score === null) {
      throw new ScanDiffError("Only finished scans can be compared");
    }
  }
}

/**
 * Compares two succeeded scans of one site. Order doesn't matter: the older
 * scan is always "from". Throws ScanDiffError for scans that can't be compared.
 */
export function diffScans(first: ScanDetail, second: ScanDetail): ScanDiff {
  checkComparable(first, second);
  const swapped = isNewer(first, second);
  const from = swapped ? second : first;
  const to = swapped ? first : second;

  const before = indexFindings(from.findings);
  const after = indexFindings(to.findings);
  // Newer scan's order first, then checks only the older scan ran.
  const keys = [...after.keys(), ...[...before.keys()].filter((k) => !after.has(k))];
  const order = new Map(keys.map((key, index) => [key, index]));

  const buckets: Record<ChangeKind, FindingChange[]> = {
    worse: [],
    better: [],
    changed: [],
    unchanged: [],
  };
  for (const key of keys) {
    const b = before.get(key) ?? null;
    const a = after.get(key) ?? null;
    const sample = a ?? b;
    if (sample === null) continue;
    const kind = classifyChange(b, a);
    // eslint-disable-next-line security/detect-object-injection -- ChangeKind is a closed union
    buckets[kind].push({
      key,
      category: sample.category,
      check: sample.check,
      kind,
      before: b,
      after: a,
      pointsDelta: cost(a).lost - cost(b).lost,
    });
  }
  const byOrder = (x: FindingChange, y: FindingChange) =>
    (order.get(x.key) ?? 0) - (order.get(y.key) ?? 0);
  buckets.worse.sort((x, y) => y.pointsDelta - x.pointsDelta || byOrder(x, y));
  buckets.better.sort((x, y) => x.pointsDelta - y.pointsDelta || byOrder(x, y));

  return {
    from,
    to,
    swapped,
    scoreDelta: (to.score ?? 0) - (from.score ?? 0),
    gradeDirection: gradeDirection(from.grade, to.grade),
    worse: buckets.worse,
    better: buckets.better,
    changed: buckets.changed,
    unchanged: buckets.unchanged,
    engineChanged: from.engineVersion !== to.engineVersion,
  };
}

/** "+5" / "−3" / "±0", with a real minus sign. */
export function formatDelta(delta: number): string {
  if (delta > 0) return `+${String(delta)}`;
  if (delta < 0) return `−${String(-delta)}`;
  return "±0";
}

/** One line for the top of the diff page. */
export function diffHeadline(diff: Pick<ScanDiff, "worse" | "better" | "scoreDelta">): string {
  const worse = diff.worse.length;
  const better = diff.better.length;
  if (worse === 0 && better === 0) return "No change in any graded check";
  const parts: string[] = [];
  if (worse > 0) parts.push(`${String(worse)} ${worse === 1 ? "check" : "checks"} got worse`);
  if (better > 0) parts.push(`${String(better)} improved`);
  return `${parts.join(", ")} (score ${formatDelta(diff.scoreDelta)})`;
}

/** Short label for a finding's state in the diff table. */
export function stateLabel(finding: ScanFinding | null): string {
  if (finding === null) return "Not checked";
  switch (finding.status) {
    case "pass":
      return "Pass";
    case "info":
      return "Info";
    case "warn":
      return "Warning";
    case "fail":
      return "Fail";
  }
}

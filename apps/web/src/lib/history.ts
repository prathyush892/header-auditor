/**
 * Grade history: loading a site's scans across pages, turning them into
 * chart points, and the chart's geometry (pure numbers, so it's unit-tested
 * without a DOM; the component only draws what this returns).
 */
import {
  type ApiClient,
  type CallOptions,
  type Grade,
  isSiteId,
  MAX_SITES_PAGE_SIZE,
  type Scan,
} from "./api";

/** Enough for ~6 months of daily scans; older ones are left off the chart. */
export const HISTORY_MAX_SCANS = 200;

export interface LoadedHistory {
  /** Newest first, as the API returns them. */
  readonly scans: readonly Scan[];
  /** True when the site has more scans than `maxScans`. */
  readonly truncated: boolean;
}

/**
 * Pages through `GET /sites/:id/scans` until the end or `maxScans`. Each page
 * is a separate request, so a huge history can't turn into one huge response.
 */
export async function loadScanHistory(
  api: Pick<ApiClient, "listScans">,
  siteId: string,
  options: CallOptions & { readonly maxScans?: number } = {},
): Promise<LoadedHistory> {
  const maxScans = options.maxScans ?? HISTORY_MAX_SCANS;
  if (!Number.isInteger(maxScans) || maxScans < 1) {
    throw new RangeError("maxScans must be a positive integer");
  }
  const call = options.signal === undefined ? {} : { signal: options.signal };
  const scans: Scan[] = [];
  const seenCursors = new Set<string>();
  let cursor: string | undefined;
  for (;;) {
    const limit = Math.min(MAX_SITES_PAGE_SIZE, maxScans - scans.length);
    const page = await api.listScans(
      siteId,
      cursor === undefined ? { limit } : { limit, cursor },
      call,
    );
    scans.push(...page.items.slice(0, limit));
    if (page.nextCursor === null) return { scans, truncated: false };
    if (scans.length >= maxScans) return { scans, truncated: true };
    // A cursor that repeats would loop forever; treat it as the end.
    if (seenCursors.has(page.nextCursor) || page.items.length === 0) {
      return { scans, truncated: false };
    }
    seenCursors.add(page.nextCursor);
    cursor = page.nextCursor;
  }
}

export interface GradePoint {
  readonly scanId: string;
  readonly createdAt: string;
  readonly score: number;
  readonly grade: Grade;
}

/** Succeeded scans with a grade, oldest first (the order a chart reads). */
export function gradePoints(scans: readonly Scan[]): GradePoint[] {
  const points: GradePoint[] = [];
  for (const scan of scans) {
    if (scan.status !== "succeeded" || scan.score === null || scan.grade === null) continue;
    points.push({
      scanId: scan.id,
      createdAt: scan.createdAt,
      score: scan.score,
      grade: scan.grade,
    });
  }
  points.sort(
    (a, b) =>
      Date.parse(a.createdAt) - Date.parse(b.createdAt) ||
      (a.scanId < b.scanId ? -1 : a.scanId > b.scanId ? 1 : 0),
  );
  return points;
}

/**
 * Lowest score for each grade. Mirrors core's GRADE_CUTOFFS (a test checks
 * they agree); copied rather than imported so the dashboard bundle doesn't
 * pull in the scan engine.
 */
export const GRADE_BANDS: readonly (readonly [minScore: number, grade: Grade])[] = [
  [90, "A"],
  [75, "B"],
  [60, "C"],
  [40, "D"],
  [0, "F"],
];

export interface ChartSize {
  readonly width: number;
  readonly height: number;
}

export const CHART_PADDING = { top: 8, right: 12, bottom: 24, left: 32 } as const;

export interface ChartDot extends GradePoint {
  readonly x: number;
  readonly y: number;
}

export interface ChartBand {
  readonly grade: Grade;
  readonly minScore: number;
  /** Top edge (higher score) and bottom edge, in SVG units. */
  readonly y0: number;
  readonly y1: number;
}

export interface ChartGeometry extends ChartSize {
  readonly dots: readonly ChartDot[];
  /** SVG path `d` through the dots; "" for fewer than two. */
  readonly path: string;
  readonly bands: readonly ChartBand[];
  /** Score gridlines (0, 25, 50, 75, 100). */
  readonly ticks: readonly { readonly score: number; readonly y: number }[];
}

function round(value: number): number {
  return Math.round(value * 10) / 10;
}

/**
 * Lays the points out evenly from left to right, score 0 at the bottom and
 * 100 at the top. Spacing is by scan, not by time: a burst of manual scans on
 * one day would otherwise pile up on top of each other.
 */
export function chartGeometry(points: readonly GradePoint[], size: ChartSize): ChartGeometry {
  const { width, height } = size;
  const pad = CHART_PADDING;
  if (
    !Number.isFinite(width) ||
    !Number.isFinite(height) ||
    width <= pad.left + pad.right ||
    height <= pad.top + pad.bottom
  ) {
    throw new RangeError("chart is too small for its padding");
  }
  const innerW = width - pad.left - pad.right;
  const innerH = height - pad.top - pad.bottom;
  const yFor = (score: number) =>
    round(pad.top + innerH * (1 - Math.min(100, Math.max(0, score)) / 100));
  const xFor = (index: number) =>
    round(
      points.length <= 1
        ? pad.left + innerW / 2
        : pad.left + (innerW * index) / (points.length - 1),
    );

  const dots = points.map((point, index) => ({ ...point, x: xFor(index), y: yFor(point.score) }));
  const path =
    dots.length < 2
      ? ""
      : dots.map((d, i) => `${i === 0 ? "M" : "L"}${String(d.x)} ${String(d.y)}`).join(" ");

  const bands: ChartBand[] = [];
  let upper = 100;
  for (const [minScore, grade] of GRADE_BANDS) {
    bands.push({ grade, minScore, y0: yFor(upper), y1: yFor(minScore) });
    upper = minScore;
  }
  const ticks = [0, 25, 50, 75, 100].map((score) => ({ score, y: yFor(score) }));
  return { width, height, dots, path, bands, ticks };
}

export type TrendDirection = "up" | "down" | "flat" | "none";

export interface Trend {
  readonly direction: TrendDirection;
  /** Latest score minus the first score on the chart. */
  readonly delta: number;
  readonly text: string;
}

/** "Up 12 points over 8 scans" — first point on the chart vs the latest. */
export function trendSummary(points: readonly GradePoint[]): Trend {
  const first = points[0];
  const last = points.at(-1);
  if (first === undefined || last === undefined) {
    return { direction: "none", delta: 0, text: "No finished scans yet" };
  }
  if (points.length === 1) {
    return { direction: "none", delta: 0, text: "One finished scan so far" };
  }
  const delta = last.score - first.score;
  const over = `over ${String(points.length)} scans`;
  if (delta === 0) return { direction: "flat", delta, text: `No change ${over}` };
  const amount = `${String(Math.abs(delta))} ${Math.abs(delta) === 1 ? "point" : "points"}`;
  return delta > 0
    ? { direction: "up", delta, text: `Up ${amount} ${over}` }
    : { direction: "down", delta, text: `Down ${amount} ${over}` };
}

export interface Comparison {
  readonly from: string;
  readonly to: string;
}

/**
 * Which two scans the compare page shows. `to` defaults to the latest finished
 * scan, `from` to the finished scan just before `to`. Null when there aren't
 * two finished scans to compare, or a requested id isn't one of them.
 */
export function pickComparison(
  points: readonly GradePoint[],
  requested: { readonly from?: string | undefined; readonly to?: string | undefined },
): Comparison | null {
  const ids = points.map((p) => p.scanId);
  const toIndex = requested.to === undefined ? ids.length - 1 : ids.indexOf(requested.to);
  if (toIndex < 0) return null;
  const fromIndex = requested.from === undefined ? toIndex - 1 : ids.indexOf(requested.from);
  if (fromIndex < 0 || fromIndex === toIndex) return null;
  const from = ids.at(fromIndex);
  const to = ids.at(toIndex);
  return from === undefined || to === undefined ? null : { from, to };
}

export interface CompareParams {
  readonly from?: string;
  readonly to?: string;
  /** A parameter was present but isn't a scan id (or was repeated). */
  readonly invalid: boolean;
}

/** Reads `?from=&to=` from the compare page's search params; ids must be UUIDs. */
export function parseCompareParams(
  params: Readonly<Record<string, string | readonly string[] | undefined>>,
): CompareParams {
  let invalid = false;
  const read = (name: "from" | "to"): string | undefined => {
    // eslint-disable-next-line security/detect-object-injection -- name is a closed union
    const value = params[name];
    if (value === undefined) return undefined;
    if (typeof value !== "string" || !isSiteId(value)) {
      invalid = true;
      return undefined;
    }
    return value.toLowerCase();
  };
  const from = read("from");
  const to = read("to");
  return {
    ...(from === undefined ? {} : { from }),
    ...(to === undefined ? {} : { to }),
    invalid,
  };
}

/** `/dashboard/sites/:id/compare?from=&to=`; ids are validated, never interpolated raw. */
export function compareHref(siteId: string, comparison: Partial<Comparison> = {}): string {
  if (!isSiteId(siteId)) throw new TypeError("Invalid site id");
  const query = new URLSearchParams();
  for (const name of ["from", "to"] as const) {
    // eslint-disable-next-line security/detect-object-injection -- name is a closed union
    const id = comparison[name];
    if (id === undefined) continue;
    if (!isSiteId(id)) throw new TypeError(`Invalid ${name} scan id`);
    query.set(name, id.toLowerCase());
  }
  const qs = query.toString();
  return `/dashboard/sites/${siteId.toLowerCase()}/compare${qs === "" ? "" : `?${qs}`}`;
}

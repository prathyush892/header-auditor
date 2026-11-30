import { GRADE_CUTOFFS } from "@header-auditor/core";
import { describe, expect, it, vi } from "vitest";

import type { CallOptions, ListScansOptions, Scan, ScanPage } from "@/lib/api";
import {
  CHART_PADDING,
  chartGeometry,
  compareHref,
  GRADE_BANDS,
  gradePoints,
  loadScanHistory,
  parseCompareParams,
  pickComparison,
  trendSummary,
} from "@/lib/history";

const SITE = "0b9f4c8e-3f7a-4c2e-9a1d-5e6f7a8b9c0d";

function uuid(n: number): string {
  return `00000000-0000-4000-8000-${n.toString(16).padStart(12, "0")}`;
}

function scan(n: number, overrides: Partial<Scan> = {}): Scan {
  const at = new Date(Date.UTC(2026, 10, 1) + n * 86_400_000).toISOString();
  return {
    id: uuid(n),
    siteId: SITE,
    status: "succeeded",
    trigger: "scheduled",
    requestedUrl: "https://www.example.com",
    finalUrl: "https://www.example.com/",
    httpStatus: 200,
    score: 50 + n,
    grade: "D",
    engineVersion: "1.0.0",
    error: null,
    createdAt: at,
    startedAt: at,
    finishedAt: at,
    ...overrides,
  };
}

/** A fake `listScans` over `total` scans, newest first, with numeric cursors. */
function pagedApi(total: number, options: { cursorLoop?: boolean } = {}) {
  const all = Array.from({ length: total }, (_, i) => scan(total - i));
  const listScans = vi.fn(
    (_siteId: string, list: ListScansOptions = {}, _call: CallOptions = {}): Promise<ScanPage> => {
      const start = list.cursor === undefined ? 0 : Number(list.cursor);
      const limit = list.limit ?? 20;
      const items = all.slice(start, start + limit);
      const end = start + items.length;
      const nextCursor =
        end < all.length ? (options.cursorLoop === true ? "0" : String(end)) : null;
      return Promise.resolve({ items, nextCursor });
    },
  );
  return { listScans, all };
}

describe("loadScanHistory", () => {
  it("pages through the whole history, 100 at a time", async () => {
    const api = pagedApi(230);
    const result = await loadScanHistory(api, SITE, { maxScans: 500 });
    expect(result.truncated).toBe(false);
    expect(result.scans).toHaveLength(230);
    expect(api.listScans.mock.calls.map((c) => c[1])).toEqual([
      { limit: 100 },
      { limit: 100, cursor: "100" },
      { limit: 100, cursor: "200" },
    ]);
  });

  it("stops at maxScans and says so", async () => {
    const api = pagedApi(230);
    const result = await loadScanHistory(api, SITE, { maxScans: 150 });
    expect(result.scans).toHaveLength(150);
    expect(result.truncated).toBe(true);
    expect(api.listScans.mock.calls.at(-1)?.[1]).toEqual({ limit: 50, cursor: "100" });
  });

  it("is not truncated when the history ends exactly at the cap", async () => {
    const result = await loadScanHistory(pagedApi(100), SITE, { maxScans: 100 });
    expect(result).toMatchObject({ truncated: false });
    expect(result.scans).toHaveLength(100);
  });

  it("doesn't loop forever on a repeating cursor", async () => {
    const api = pagedApi(300, { cursorLoop: true });
    const result = await loadScanHistory(api, SITE, { maxScans: 1000 });
    expect(api.listScans).toHaveBeenCalledTimes(2);
    expect(result.scans.length).toBeLessThanOrEqual(200);
  });

  it("passes the abort signal and validates maxScans", async () => {
    const api = pagedApi(3);
    const controller = new AbortController();
    await loadScanHistory(api, SITE, { signal: controller.signal });
    expect(api.listScans.mock.calls[0]?.[2]).toEqual({ signal: controller.signal });
    await expect(loadScanHistory(api, SITE, { maxScans: 0 })).rejects.toThrow(RangeError);
    await expect(loadScanHistory(api, SITE, { maxScans: 1.5 })).rejects.toThrow(RangeError);
  });
});

describe("gradePoints", () => {
  it("keeps finished scans with a grade, oldest first", () => {
    const points = gradePoints([
      scan(3),
      scan(2, { status: "failed", score: null, grade: null }),
      scan(1),
      scan(4, { status: "running", score: null, grade: null }),
    ]);
    expect(points.map((p) => p.scanId)).toEqual([uuid(1), uuid(3)]);
    expect(points[0]).toEqual({
      scanId: uuid(1),
      createdAt: scan(1).createdAt,
      score: 51,
      grade: "D",
    });
  });

  it("orders same-time scans by id", () => {
    const at = "2026-11-01T00:00:00.000Z";
    const points = gradePoints([scan(9, { createdAt: at }), scan(2, { createdAt: at })]);
    expect(points.map((p) => p.scanId)).toEqual([uuid(2), uuid(9)]);
  });
});

describe("GRADE_BANDS", () => {
  it("matches the engine's grade cutoffs", () => {
    expect(GRADE_BANDS.slice(0, -1)).toEqual(GRADE_CUTOFFS);
    expect(GRADE_BANDS.at(-1)).toEqual([0, "F"]);
  });
});

describe("chartGeometry", () => {
  const size = { width: 640, height: 200 };
  const innerH = 200 - CHART_PADDING.top - CHART_PADDING.bottom;

  it("spaces points evenly and maps 0-100 to bottom-top", () => {
    const points = gradePoints([
      scan(1, { score: 0 }),
      scan(2, { score: 50 }),
      scan(3, { score: 100 }),
    ]);
    const g = chartGeometry(points, size);
    expect(g.dots.map((d) => d.x)).toEqual([CHART_PADDING.left, 330, 640 - CHART_PADDING.right]);
    expect(g.dots.map((d) => d.y)).toEqual([
      CHART_PADDING.top + innerH,
      CHART_PADDING.top + innerH / 2,
      CHART_PADDING.top,
    ]);
    expect(g.path).toBe(`M32 176 L330 92 L628 8`);
  });

  it("centres a single point and draws no line", () => {
    const g = chartGeometry(gradePoints([scan(1, { score: 75 })]), size);
    expect(g.dots[0]?.x).toBe(
      CHART_PADDING.left + (640 - CHART_PADDING.left - CHART_PADDING.right) / 2,
    );
    expect(g.path).toBe("");
    expect(chartGeometry([], size).dots).toEqual([]);
  });

  it("draws grade bands that tile the chart top to bottom", () => {
    const g = chartGeometry([], size);
    expect(g.bands.map((b) => b.grade)).toEqual(["A", "B", "C", "D", "F"]);
    expect(g.bands[0]?.y0).toBe(CHART_PADDING.top);
    expect(g.bands.at(-1)?.y1).toBe(CHART_PADDING.top + innerH);
    g.bands.slice(1).forEach((band, i) => {
      expect(band.y0).toBe(g.bands.at(i)?.y1);
    });
    expect(g.ticks.map((t) => t.score)).toEqual([0, 25, 50, 75, 100]);
  });

  it("rejects sizes smaller than the padding", () => {
    expect(() => chartGeometry([], { width: 10, height: 200 })).toThrow(RangeError);
    expect(() => chartGeometry([], { width: 640, height: Number.NaN })).toThrow(RangeError);
  });
});

describe("trendSummary", () => {
  it("compares the first and latest scores", () => {
    expect(trendSummary([])).toMatchObject({ direction: "none" });
    expect(trendSummary(gradePoints([scan(1)]))).toMatchObject({
      direction: "none",
      text: "One finished scan so far",
    });
    expect(trendSummary(gradePoints([scan(1, { score: 40 }), scan(2, { score: 52 })]))).toEqual({
      direction: "up",
      delta: 12,
      text: "Up 12 points over 2 scans",
    });
    expect(
      trendSummary(gradePoints([scan(1, { score: 90 }), scan(2), scan(3, { score: 89 })])),
    ).toMatchObject({ direction: "down", text: "Down 1 point over 3 scans" });
    expect(trendSummary(gradePoints([scan(1, { score: 7 }), scan(2, { score: 7 })]))).toMatchObject(
      {
        direction: "flat",
        text: "No change over 2 scans",
      },
    );
  });
});

describe("pickComparison", () => {
  const points = gradePoints([scan(1), scan(2), scan(3)]);

  it("defaults to the latest two", () => {
    expect(pickComparison(points, {})).toEqual({ from: uuid(2), to: uuid(3) });
  });

  it("uses the scan before `to` when only `to` is given", () => {
    expect(pickComparison(points, { to: uuid(2) })).toEqual({ from: uuid(1), to: uuid(2) });
    expect(pickComparison(points, { to: uuid(1) })).toBeNull();
  });

  it("accepts any two distinct finished scans", () => {
    expect(pickComparison(points, { from: uuid(3), to: uuid(1) })).toEqual({
      from: uuid(3),
      to: uuid(1),
    });
    expect(pickComparison(points, { from: uuid(2), to: uuid(2) })).toBeNull();
    expect(pickComparison(points, { from: uuid(99) })).toBeNull();
    expect(pickComparison(points.slice(0, 1), {})).toBeNull();
    expect(pickComparison([], {})).toBeNull();
  });
});

describe("parseCompareParams / compareHref", () => {
  it("accepts UUIDs, lower-cased", () => {
    expect(parseCompareParams({ from: uuid(1).toUpperCase(), to: uuid(2) })).toEqual({
      from: uuid(1),
      to: uuid(2),
      invalid: false,
    });
    expect(parseCompareParams({})).toEqual({ invalid: false });
  });

  it.each([
    [{ from: "../../verify" }],
    [{ to: "x" }],
    [{ to: [uuid(1), uuid(2)] }],
    [{ from: "" }],
  ])("flags %j as invalid", (params) => {
    expect(parseCompareParams(params).invalid).toBe(true);
  });

  it("builds links only from valid ids", () => {
    expect(compareHref(SITE)).toBe(`/dashboard/sites/${SITE}/compare`);
    expect(compareHref(SITE.toUpperCase(), { from: uuid(1), to: uuid(2) })).toBe(
      `/dashboard/sites/${SITE}/compare?from=${uuid(1)}&to=${uuid(2)}`,
    );
    expect(() => compareHref("nope")).toThrow(TypeError);
    expect(() => compareHref(SITE, { to: "javascript:alert(1)" })).toThrow(TypeError);
  });
});

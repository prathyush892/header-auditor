"use client";

import { useCallback, useEffect, useMemo, useState } from "react";

import { Alert } from "@/components/alert";
import { Button } from "@/components/button";
import { describeError, type Scan } from "@/lib/api";
import {
  gradePoints,
  HISTORY_MAX_SCANS,
  loadScanHistory,
  pickComparison,
  trendSummary,
  type TrendDirection,
} from "@/lib/history";
import { useSession } from "@/lib/session";

import { ComparePicker } from "./compare-picker";
import { GradeChart } from "./grade-chart";

type HistoryState =
  | { readonly status: "loading" }
  | { readonly status: "error"; readonly message: string }
  | { readonly status: "ready"; readonly scans: readonly Scan[]; readonly truncated: boolean };

const TREND_STYLE: Readonly<Record<TrendDirection, string>> = {
  up: "text-emerald-700 dark:text-emerald-300",
  down: "text-red-700 dark:text-red-300",
  flat: "text-slate-600 dark:text-slate-400",
  none: "text-slate-600 dark:text-slate-400",
};

/** Score-over-time chart for one site, plus a picker to diff two scans. */
export function GradeHistory({ siteId }: { readonly siteId: string }) {
  const { api } = useSession();
  const [state, setState] = useState<HistoryState>({ status: "loading" });

  const load = useCallback(
    async (signal?: AbortSignal): Promise<HistoryState | null> => {
      try {
        const history = await loadScanHistory(api, siteId, signal === undefined ? {} : { signal });
        return { status: "ready", ...history };
      } catch (error) {
        if (signal?.aborted === true) return null;
        return { status: "error", message: describeError(error) };
      }
    },
    [api, siteId],
  );

  useEffect(() => {
    const controller = new AbortController();
    void load(controller.signal).then((next) => {
      if (next !== null && !controller.signal.aborted) setState(next);
    });
    return () => {
      controller.abort();
    };
  }, [load]);

  const points = useMemo(() => (state.status === "ready" ? gradePoints(state.scans) : []), [state]);

  if (state.status === "loading") {
    return (
      <p className="text-sm text-slate-500" aria-busy="true">
        Loading history…
      </p>
    );
  }
  if (state.status === "error") {
    return (
      <div className="flex flex-col items-start gap-3">
        <Alert tone="error">{state.message}</Alert>
        <Button
          variant="secondary"
          onClick={() => {
            setState({ status: "loading" });
            void load().then((next) => {
              if (next !== null) setState(next);
            });
          }}
        >
          Try again
        </Button>
      </div>
    );
  }

  const trend = trendSummary(points);
  const comparison = pickComparison(points, {});
  return (
    <div className="flex flex-col gap-4">
      <p className={`text-sm font-medium ${TREND_STYLE[trend.direction]}`}>{trend.text}</p>
      {points.length === 0 ? null : <GradeChart points={points} />}
      {state.truncated ? (
        <p className="text-xs text-slate-500">
          Showing the latest {String(HISTORY_MAX_SCANS)} scans.
        </p>
      ) : null}
      {comparison === null ? (
        <p className="text-sm text-slate-600 dark:text-slate-400">
          Run at least two scans to compare them.
        </p>
      ) : (
        <div className="flex flex-col gap-2 border-t border-slate-200 pt-4 dark:border-slate-800">
          <h3 className="text-sm font-semibold">What changed between two scans</h3>
          <ComparePicker siteId={siteId} points={points} initial={comparison} />
        </div>
      )}
    </div>
  );
}

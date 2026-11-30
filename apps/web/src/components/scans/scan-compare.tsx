"use client";

import Link from "next/link";
import { useEffect, useMemo, useState } from "react";

import { Alert } from "@/components/alert";
import { ApiError, describeError, isSiteId, type ScanDetail } from "@/lib/api";
import {
  type CompareParams,
  type Comparison,
  type GradePoint,
  gradePoints,
  loadScanHistory,
  pickComparison,
} from "@/lib/history";
import { CATEGORY_LABELS } from "@/lib/report";
import {
  diffHeadline,
  diffScans,
  type FindingChange,
  formatDelta,
  type ScanDiff,
  stateLabel,
} from "@/lib/scan-diff";
import { useSession } from "@/lib/session";

import { ComparePicker } from "./compare-picker";
import { GradeBadge } from "./grade-badge";

type CompareState =
  | { readonly status: "loading" }
  | { readonly status: "not-found" }
  | { readonly status: "error"; readonly message: string }
  /** The site exists but the requested pair can't be compared. */
  | { readonly status: "unavailable"; readonly points: readonly GradePoint[] }
  | {
      readonly status: "ready";
      readonly diff: ScanDiff;
      readonly points: readonly GradePoint[];
      readonly comparison: Comparison;
    };

function reportHref(scan: Pick<ScanDetail, "siteId" | "id">): string {
  return `/dashboard/sites/${scan.siteId}/scans/${scan.id}`;
}

function BackLink({ siteId }: { readonly siteId: string }) {
  return (
    <Link
      href={isSiteId(siteId) ? `/dashboard/sites/${siteId.toLowerCase()}` : "/dashboard"}
      className="text-sm text-slate-500 hover:text-slate-800 dark:hover:text-white"
    >
      ← Back to site
    </Link>
  );
}

/** Diff of two scans of one site; `params` comes from `?from=&to=`. */
export function ScanCompare({
  siteId,
  params,
}: {
  readonly siteId: string;
  readonly params: CompareParams;
}) {
  const { api } = useSession();
  const valid = isSiteId(siteId) && !params.invalid;
  const [state, setState] = useState<CompareState>(() =>
    valid ? { status: "loading" } : { status: "not-found" },
  );
  const { from, to } = params;

  useEffect(() => {
    if (!valid) return undefined;
    const controller = new AbortController();
    const call = { signal: controller.signal };
    async function run(): Promise<CompareState> {
      const history = await loadScanHistory(api, siteId, call);
      const points = gradePoints(history.scans);
      const comparison = pickComparison(points, { from, to });
      if (comparison === null) return { status: "unavailable", points };
      const [a, b] = await Promise.all([
        api.getScan(siteId, comparison.from, call),
        api.getScan(siteId, comparison.to, call),
      ]);
      return { status: "ready", diff: diffScans(a, b), points, comparison };
    }
    run().then(
      (next) => {
        if (!controller.signal.aborted) setState(next);
      },
      (error: unknown) => {
        if (controller.signal.aborted) return;
        if (error instanceof ApiError && error.status === 404) {
          setState({ status: "not-found" });
          return;
        }
        setState({ status: "error", message: describeError(error) });
      },
    );
    return () => {
      controller.abort();
    };
  }, [api, siteId, from, to, valid]);

  if (state.status === "loading") {
    return (
      <p className="text-sm text-slate-500" aria-busy="true">
        Comparing scans…
      </p>
    );
  }
  if (state.status === "not-found") {
    return (
      <div className="flex flex-col items-start gap-3">
        <h1 className="text-2xl font-bold tracking-tight">Scans not found</h1>
        <p className="text-sm text-slate-600 dark:text-slate-400">
          The site or one of the scans may have been removed, or the link is wrong.
        </p>
        <Link href="/dashboard" className="text-sm font-medium text-brand-600 hover:text-brand-700">
          Back to your sites
        </Link>
      </div>
    );
  }
  if (state.status === "error") {
    return (
      <div className="flex flex-col items-start gap-3">
        <BackLink siteId={siteId} />
        <Alert tone="error">{state.message}</Alert>
      </div>
    );
  }
  if (state.status === "unavailable") {
    const fallback = pickComparison(state.points, {});
    return (
      <div className="flex flex-col items-start gap-4">
        <BackLink siteId={siteId} />
        <h1 className="text-2xl font-bold tracking-tight">Compare scans</h1>
        <Alert tone="warning">
          {fallback === null
            ? "This site needs at least two finished scans before they can be compared."
            : "Those scans can't be compared. Only finished scans of this site can be, and there must be an earlier one to compare against."}
        </Alert>
        {fallback === null ? null : (
          <ComparePicker siteId={siteId} points={state.points} initial={fallback} />
        )}
      </div>
    );
  }
  return (
    <ReadyCompare
      siteId={siteId}
      diff={state.diff}
      points={state.points}
      comparison={state.comparison}
    />
  );
}

function ReadyCompare({
  siteId,
  diff,
  points,
  comparison,
}: {
  readonly siteId: string;
  readonly diff: ScanDiff;
  readonly points: readonly GradePoint[];
  readonly comparison: Comparison;
}) {
  const headline = useMemo(() => diffHeadline(diff), [diff]);
  return (
    <div className="flex flex-col gap-6">
      <BackLink siteId={siteId} />
      <section
        aria-label="Comparison summary"
        className="flex flex-col gap-4 rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900"
      >
        <h1 className="text-2xl font-bold tracking-tight">Compare scans</h1>
        <div className="flex flex-wrap items-center gap-4">
          <ScanTile scan={diff.from} label="From" />
          <span aria-hidden="true" className="text-2xl text-slate-400">
            →
          </span>
          <ScanTile scan={diff.to} label="To" />
        </div>
        <p
          className={`text-sm font-medium ${diff.worse.length > 0 ? "text-red-700 dark:text-red-300" : "text-slate-700 dark:text-slate-300"}`}
          aria-live="polite"
        >
          {headline}
        </p>
        {diff.swapped ? (
          <p className="text-xs text-slate-500">
            Shown oldest first, so &ldquo;worse&rdquo; means worse in the newer scan.
          </p>
        ) : null}
        {diff.engineChanged ? (
          <Alert tone="warning">
            These scans ran on different engine versions. Some differences may come from changed
            checks rather than changes to the site.
          </Alert>
        ) : null}
        <ComparePicker
          key={`${comparison.from}/${comparison.to}`}
          siteId={siteId}
          points={points}
          initial={comparison}
        />
      </section>

      <ChangeSection
        id="worse"
        title="Got worse"
        tone="text-red-700 dark:text-red-300"
        changes={diff.worse}
        empty="Nothing got worse."
        showFix
      />
      <ChangeSection
        id="better"
        title="Improved"
        tone="text-emerald-700 dark:text-emerald-300"
        changes={diff.better}
        empty="Nothing improved."
      />
      {diff.changed.length > 0 ? (
        <ChangeSection
          id="changed"
          title="Same result, different detail"
          tone="text-slate-600 dark:text-slate-400"
          changes={diff.changed}
          empty=""
        />
      ) : null}
      <p className="text-xs text-slate-500">
        {String(diff.unchanged.length)} {diff.unchanged.length === 1 ? "check" : "checks"}{" "}
        unchanged.
      </p>
    </div>
  );
}

function ScanTile({ scan, label }: { readonly scan: ScanDetail; readonly label: string }) {
  return (
    <Link
      href={reportHref(scan)}
      className="flex items-center gap-3 rounded-lg border border-slate-200 px-3 py-2 hover:bg-slate-50 dark:border-slate-800 dark:hover:bg-slate-800/50"
    >
      <GradeBadge grade={scan.grade} size="sm" />
      <span className="flex flex-col text-sm">
        <span className="text-xs uppercase tracking-wide text-slate-500">{label}</span>
        <span>
          <time dateTime={scan.createdAt}>{new Date(scan.createdAt).toLocaleString()}</time>
          {scan.score === null ? null : ` · ${String(scan.score)}/100`}
        </span>
      </span>
    </Link>
  );
}

function ChangeSection({
  id,
  title,
  tone,
  changes,
  empty,
  showFix = false,
}: {
  readonly id: string;
  readonly title: string;
  readonly tone: string;
  readonly changes: readonly FindingChange[];
  readonly empty: string;
  readonly showFix?: boolean;
}) {
  return (
    <section
      aria-labelledby={`diff-${id}`}
      className="rounded-xl border border-slate-200 bg-white px-6 py-4 dark:border-slate-800 dark:bg-slate-900"
    >
      <h2 id={`diff-${id}`} className={`text-sm font-semibold uppercase tracking-wide ${tone}`}>
        {title} ({String(changes.length)})
      </h2>
      {changes.length === 0 ? (
        <p className="py-2 text-sm text-slate-600 dark:text-slate-400">{empty}</p>
      ) : (
        <ul className="divide-y divide-slate-200 dark:divide-slate-800">
          {changes.map((change) => (
            <ChangeItem key={change.key} change={change} showFix={showFix} />
          ))}
        </ul>
      )}
    </section>
  );
}

function ChangeItem({
  change,
  showFix,
}: {
  readonly change: FindingChange;
  readonly showFix: boolean;
}) {
  const current = change.after ?? change.before;
  return (
    <li className="flex flex-col gap-1 py-3">
      <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
        <span className="font-medium">{change.check}</span>
        <span className="text-xs text-slate-500">{CATEGORY_LABELS[change.category]}</span>
        <span className="text-sm text-slate-600 dark:text-slate-400">
          {stateLabel(change.before)} → {stateLabel(change.after)}
        </span>
        {change.pointsDelta === 0 ? null : (
          <span className="text-xs font-semibold text-slate-600 dark:text-slate-400">
            {formatDelta(-change.pointsDelta)} pts
          </span>
        )}
      </div>
      {change.before !== null &&
      change.after !== null &&
      change.before.detail !== change.after.detail ? (
        <dl className="grid grid-cols-[auto_1fr] gap-x-2 text-sm">
          <dt className="text-slate-500">Before</dt>
          <dd className="whitespace-pre-wrap break-words">{change.before.detail}</dd>
          <dt className="text-slate-500">After</dt>
          <dd className="whitespace-pre-wrap break-words">{change.after.detail}</dd>
        </dl>
      ) : current === null ? null : (
        <p className="whitespace-pre-wrap break-words text-sm">{current.detail}</p>
      )}
      {showFix && change.after !== null && change.after.recommendation !== "" ? (
        <p className="whitespace-pre-wrap break-words text-sm text-slate-600 dark:text-slate-400">
          <span className="font-medium">Fix: </span>
          {change.after.recommendation}
        </p>
      ) : null}
    </li>
  );
}

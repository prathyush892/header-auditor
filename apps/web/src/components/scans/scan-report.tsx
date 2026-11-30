"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useState } from "react";

import { Alert } from "@/components/alert";
import { Button } from "@/components/button";
import { ApiError, describeError, isSiteId, type ScanDetail } from "@/lib/api";
import { fixesFor } from "@/lib/fix-snippets";
import { compareHref } from "@/lib/history";
import {
  countBySeverity,
  groupFindings,
  isScanActive,
  issueSummary,
  pollDelay,
  SCAN_STATUS_LABELS,
  scanDuration,
  SEVERITIES,
  SEVERITY_LABELS,
  type Severity,
} from "@/lib/report";
import { useSession } from "@/lib/session";

import { FindingItem } from "./finding-item";
import { GradeBadge } from "./grade-badge";
import { SnippetTabs } from "./snippet-tabs";

type ReportState =
  | { readonly status: "loading" }
  | { readonly status: "not-found" }
  | { readonly status: "error"; readonly message: string }
  | {
      readonly status: "ready";
      readonly scan: ScanDetail;
      /** Polls made since the scan was last seen to change state (drives the backoff). */
      readonly attempt: number;
      /** Every completed poll bumps this, so the polling effect schedules the next one. */
      readonly polls: number;
      /** Set when a poll failed; the last good scan stays on screen. */
      readonly pollError: string | null;
    };

const SEVERITY_STYLES: Readonly<Record<Severity, string>> = {
  high: "text-red-700 dark:text-red-300",
  medium: "text-orange-700 dark:text-orange-300",
  low: "text-amber-700 dark:text-amber-300",
  info: "text-slate-600 dark:text-slate-400",
  passed: "text-emerald-700 dark:text-emerald-300",
};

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

export function ScanReport({
  siteId,
  scanId,
}: {
  readonly siteId: string;
  readonly scanId: string;
}) {
  const { api } = useSession();
  const validIds = isSiteId(siteId) && isSiteId(scanId);
  const [state, setState] = useState<ReportState>(() =>
    validIds ? { status: "loading" } : { status: "not-found" },
  );

  const fetchScan = useCallback(
    async (signal?: AbortSignal) => api.getScan(siteId, scanId, signal ? { signal } : {}),
    [api, siteId, scanId],
  );

  /** Maps a failed fetch to a state; null when the caller cancelled. */
  const failureState = useCallback((error: unknown, signal?: AbortSignal): ReportState | null => {
    if (signal?.aborted === true) return null;
    if (error instanceof ApiError && error.status === 404) return { status: "not-found" };
    return { status: "error", message: describeError(error) };
  }, []);

  // First load.
  useEffect(() => {
    if (!validIds) return undefined;
    const controller = new AbortController();
    fetchScan(controller.signal).then(
      (scan) => {
        if (!controller.signal.aborted) {
          setState({ status: "ready", scan, attempt: 0, polls: 0, pollError: null });
        }
      },
      (error: unknown) => {
        const next = failureState(error, controller.signal);
        if (next !== null) setState(next);
      },
    );
    return () => {
      controller.abort();
    };
  }, [fetchScan, failureState, validIds]);

  // Poll while the scan is queued or running, backing off; stop after a while.
  const polling =
    state.status === "ready" && isScanActive(state.scan) ? pollDelay(state.attempt) : null;
  const polls = state.status === "ready" ? state.polls : 0;
  useEffect(() => {
    if (polling === null) return undefined;
    const controller = new AbortController();
    const timer = setTimeout(() => {
      fetchScan(controller.signal).then(
        (scan) => {
          if (controller.signal.aborted) return;
          setState((prev) => {
            if (prev.status !== "ready") return prev;
            // A status change (queued → running) restarts the backoff.
            const changed = scan.status !== prev.scan.status;
            return {
              status: "ready",
              scan,
              attempt: changed ? 0 : prev.attempt + 1,
              polls: prev.polls + 1,
              pollError: null,
            };
          });
        },
        (error: unknown) => {
          if (controller.signal.aborted) return;
          if (error instanceof ApiError && error.status === 404) {
            setState({ status: "not-found" });
            return;
          }
          setState((prev) =>
            prev.status === "ready"
              ? {
                  ...prev,
                  attempt: prev.attempt + 1,
                  polls: prev.polls + 1,
                  pollError: describeError(error),
                }
              : prev,
          );
        },
      );
    }, polling);
    return () => {
      clearTimeout(timer);
      controller.abort();
    };
    // `polls` is a dependency on purpose: each finished poll schedules the next.
  }, [polling, polls, fetchScan]);

  async function reload() {
    setState({ status: "loading" });
    try {
      const scan = await fetchScan();
      setState({ status: "ready", scan, attempt: 0, polls: 0, pollError: null });
    } catch (error) {
      setState(failureState(error) ?? { status: "error", message: describeError(error) });
    }
  }

  if (state.status === "loading") {
    return (
      <p className="text-sm text-slate-500" aria-busy="true">
        Loading report…
      </p>
    );
  }
  if (state.status === "not-found") {
    return (
      <div className="flex flex-col items-start gap-3">
        <h1 className="text-2xl font-bold tracking-tight">Scan not found</h1>
        <p className="text-sm text-slate-600 dark:text-slate-400">
          It may have been removed with its site, or the link is wrong.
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
        <Button variant="secondary" onClick={() => void reload()}>
          Try again
        </Button>
      </div>
    );
  }

  return (
    <ReadyReport
      siteId={siteId}
      scan={state.scan}
      pollError={state.pollError}
      gaveUp={isScanActive(state.scan) && polling === null}
      onReload={() => void reload()}
    />
  );
}

function ReadyReport({
  siteId,
  scan,
  pollError,
  gaveUp,
  onReload,
}: {
  readonly siteId: string;
  readonly scan: ScanDetail;
  readonly pollError: string | null;
  readonly gaveUp: boolean;
  readonly onReload: () => void;
}) {
  const groups = useMemo(() => groupFindings(scan.findings), [scan.findings]);
  const counts = useMemo(() => countBySeverity(scan.findings), [scan.findings]);
  const fixes = useMemo(() => fixesFor(scan.findings), [scan.findings]);
  const duration = scanDuration(scan);
  const active = isScanActive(scan);

  return (
    <div className="flex flex-col gap-6">
      <BackLink siteId={siteId} />

      <section
        aria-label="Summary"
        className="flex flex-wrap items-center gap-6 rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900"
      >
        <GradeBadge grade={scan.grade} />
        <div className="flex min-w-0 flex-1 flex-col gap-1">
          <h1 className="break-all text-2xl font-bold tracking-tight">
            {scan.finalUrl ?? scan.requestedUrl}
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-400">
            {scan.score === null
              ? SCAN_STATUS_LABELS[scan.status]
              : `Score ${String(scan.score)}/100`}
            {" · "}
            {scan.trigger === "scheduled" ? "Scheduled scan" : "Manual scan"}
            {" · "}
            <time dateTime={scan.createdAt}>{new Date(scan.createdAt).toLocaleString()}</time>
            {duration === null ? null : ` · took ${duration}`}
          </p>
          {scan.finalUrl !== null && scan.finalUrl.replace(/\/$/, "") !== scan.requestedUrl ? (
            <p className="break-all text-xs text-slate-500">Requested {scan.requestedUrl}</p>
          ) : null}
          {scan.status === "succeeded" ? (
            <p className="text-sm font-medium" aria-live="polite">
              {issueSummary(counts)}
            </p>
          ) : null}
          {scan.status === "succeeded" && isSiteId(siteId) ? (
            <Link
              href={compareHref(siteId, { to: scan.id })}
              className="text-sm font-medium text-brand-600 hover:text-brand-700"
            >
              Compare with the previous scan
            </Link>
          ) : null}
        </div>
      </section>

      {active ? (
        <div aria-live="polite" className="flex flex-col items-start gap-2">
          {gaveUp ? (
            <>
              <Alert tone="warning">
                This scan is taking longer than usual. Refresh to check on it.
              </Alert>
              <Button variant="secondary" onClick={onReload}>
                Refresh
              </Button>
            </>
          ) : (
            <p className="text-sm text-slate-600 dark:text-slate-400" aria-busy="true">
              {scan.status === "queued" ? "Waiting for a scanner…" : "Scanning…"} This page updates
              by itself.
            </p>
          )}
          {pollError === null ? null : <Alert tone="warning">{pollError}</Alert>}
        </div>
      ) : null}

      {scan.status === "failed" ? (
        <Alert tone="error">{scan.error ?? "The scan failed."}</Alert>
      ) : null}

      {scan.status === "succeeded" ? (
        <>
          <ul aria-label="Findings by severity" className="flex flex-wrap gap-4 text-sm">
            {SEVERITIES.map((severity) => {
              /* eslint-disable security/detect-object-injection -- severity is a closed union */
              const style = SEVERITY_STYLES[severity];
              const count = counts[severity];
              const label = SEVERITY_LABELS[severity];
              /* eslint-enable security/detect-object-injection */
              return (
                <li key={severity} className={style}>
                  <span className="font-semibold">{count}</span> {label}
                </li>
              );
            })}
          </ul>

          {fixes.length > 0 ? (
            <section
              aria-labelledby="fix-all"
              className="flex flex-col gap-3 rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900"
            >
              <h2 id="fix-all" className="text-lg font-semibold">
                Fix all header issues at once
              </h2>
              <p className="text-sm text-slate-600 dark:text-slate-400">
                One snippet for the {String(fixes.length)} header{" "}
                {fixes.length === 1 ? "check" : "checks"} below. Review the Content-Security-Policy
                before you ship it: a strict policy can block scripts your pages rely on.
              </p>
              <SnippetTabs fixes={fixes} />
            </section>
          ) : null}

          {groups.map((group) => (
            <section
              key={group.severity}
              aria-labelledby={`group-${group.severity}`}
              className="rounded-xl border border-slate-200 bg-white px-6 py-4 dark:border-slate-800 dark:bg-slate-900"
            >
              <h3
                id={`group-${group.severity}`}
                className={`text-sm font-semibold uppercase tracking-wide ${SEVERITY_STYLES[group.severity]}`}
              >
                {group.label} ({String(group.findings.length)})
              </h3>
              <ul>
                {group.findings.map((finding) => (
                  <FindingItem key={finding.index} finding={finding} />
                ))}
              </ul>
            </section>
          ))}
        </>
      ) : null}

      {scan.engineVersion === null ? null : (
        <p className="text-xs text-slate-500">Engine {scan.engineVersion}</p>
      )}
    </div>
  );
}

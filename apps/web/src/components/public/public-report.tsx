"use client";

import { useEffect, useMemo, useState } from "react";

import { Alert } from "@/components/alert";
import { FindingItem } from "@/components/scans/finding-item";
import { GradeBadge } from "@/components/scans/grade-badge";
import { ApiError, describeError, isShareId, type PublicReport } from "@/lib/api";
import { countBySeverity, groupFindings, issueSummary } from "@/lib/report";
import { useSession } from "@/lib/session";

type ViewState =
  | { readonly status: "loading" }
  | { readonly status: "not-found" }
  | { readonly status: "error"; readonly message: string }
  | { readonly status: "ready"; readonly report: PublicReport };

function NotFound() {
  return (
    <div className="flex flex-col gap-2">
      <h1 className="text-2xl font-bold tracking-tight">Report not available</h1>
      <p className="text-sm text-slate-600 dark:text-slate-400">
        The link may be wrong, or the site owner has stopped sharing this report or replaced the
        link with a new one.
      </p>
    </div>
  );
}

/**
 * The public, read-only report behind a share link. Everything shown comes
 * from `GET /public/reports/:shareId`, which only returns what the owner
 * chose to publish; findings quote the scanned site and are rendered as text.
 */
export function PublicReportView({ shareId }: { readonly shareId: string }) {
  const { api } = useSession();
  const valid = isShareId(shareId);
  const [state, setState] = useState<ViewState>(() =>
    valid ? { status: "loading" } : { status: "not-found" },
  );

  useEffect(() => {
    if (!valid) return undefined;
    const controller = new AbortController();
    api.getPublicReport(shareId, { signal: controller.signal }).then(
      (report) => {
        if (!controller.signal.aborted) setState({ status: "ready", report });
      },
      (error: unknown) => {
        if (controller.signal.aborted) return;
        setState(
          error instanceof ApiError && error.status === 404
            ? { status: "not-found" }
            : { status: "error", message: describeError(error) },
        );
      },
    );
    return () => {
      controller.abort();
    };
  }, [api, shareId, valid]);

  if (state.status === "loading") {
    return (
      <p className="text-sm text-slate-500" aria-busy="true">
        Loading report…
      </p>
    );
  }
  if (state.status === "not-found") return <NotFound />;
  if (state.status === "error") return <Alert tone="error">{state.message}</Alert>;
  return <ReadyReport report={state.report} />;
}

function ReadyReport({ report }: { readonly report: PublicReport }) {
  const { scan } = report;
  const findings = useMemo(() => scan?.findings ?? [], [scan]);
  const groups = useMemo(() => groupFindings(findings), [findings]);
  const counts = useMemo(() => countBySeverity(findings), [findings]);

  return (
    <div className="flex flex-col gap-6">
      <section
        aria-label="Summary"
        className="flex flex-wrap items-center gap-6 rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900"
      >
        <GradeBadge grade={scan?.grade ?? null} />
        <div className="flex min-w-0 flex-1 flex-col gap-1">
          <h1 className="break-all text-2xl font-bold tracking-tight">{report.url}</h1>
          {scan === null ? (
            <p className="text-sm text-slate-600 dark:text-slate-400">
              This site hasn’t been scanned yet.
            </p>
          ) : (
            <>
              <p className="text-sm text-slate-600 dark:text-slate-400">
                Score {String(scan.score)}/100 · scanned{" "}
                <time dateTime={scan.finishedAt ?? scan.createdAt}>
                  {new Date(scan.finishedAt ?? scan.createdAt).toLocaleString()}
                </time>
              </p>
              <p className="text-sm font-medium">{issueSummary(counts)}</p>
            </>
          )}
        </div>
      </section>

      {groups.map((group) => (
        <section
          key={group.severity}
          aria-labelledby={`public-group-${group.severity}`}
          className="rounded-xl border border-slate-200 bg-white px-6 py-4 dark:border-slate-800 dark:bg-slate-900"
        >
          <h2
            id={`public-group-${group.severity}`}
            className="text-sm font-semibold uppercase tracking-wide text-slate-600 dark:text-slate-300"
          >
            {group.label} ({String(group.findings.length)})
          </h2>
          <ul>
            {group.findings.map((finding) => (
              <FindingItem key={finding.index} finding={finding} />
            ))}
          </ul>
        </section>
      ))}

      <p className="text-xs text-slate-500">
        Shared by the site’s owner. Shows the latest successful scan
        {scan === null || scan.engineVersion === null ? "" : ` (engine ${scan.engineVersion})`}.
      </p>
    </div>
  );
}

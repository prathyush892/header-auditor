"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useCallback, useEffect, useState } from "react";

import { Alert } from "@/components/alert";
import { Button } from "@/components/button";
import { ApiError, describeError, type Scan, type Site } from "@/lib/api";
import { activeScan, SCAN_STATUS_LABELS, startScanErrorMessage } from "@/lib/report";
import { useSession } from "@/lib/session";

import { GradeBadge } from "./grade-badge";

export const RECENT_SCANS = 10;

type HistoryState =
  | { readonly status: "loading" }
  | { readonly status: "error"; readonly message: string }
  | { readonly status: "ready"; readonly scans: readonly Scan[]; readonly more: boolean };

function reportHref(scan: Scan): string {
  return `/dashboard/sites/${scan.siteId}/scans/${scan.id}`;
}

/** "Scan now" plus the site's most recent scans, each linking to its report. */
export function ScanHistory({ site }: { readonly site: Site }) {
  const { api } = useSession();
  const router = useRouter();
  const [state, setState] = useState<HistoryState>({ status: "loading" });
  const [starting, setStarting] = useState(false);
  const [startError, setStartError] = useState<string | null>(null);

  const fetchHistory = useCallback(
    async (signal?: AbortSignal): Promise<HistoryState | null> => {
      try {
        const page = await api.listScans(
          site.id,
          { limit: RECENT_SCANS },
          signal === undefined ? {} : { signal },
        );
        return { status: "ready", scans: page.items, more: page.nextCursor !== null };
      } catch (error) {
        if (signal?.aborted === true) return null;
        return { status: "error", message: describeError(error) };
      }
    },
    [api, site.id],
  );

  useEffect(() => {
    const controller = new AbortController();
    void fetchHistory(controller.signal).then((next) => {
      if (next !== null && !controller.signal.aborted) setState(next);
    });
    return () => {
      controller.abort();
    };
  }, [fetchHistory]);

  async function scanNow() {
    setStarting(true);
    setStartError(null);
    try {
      const scan = await api.startScan(site.id);
      router.push(reportHref(scan));
    } catch (error) {
      if (error instanceof ApiError && error.code === "SCAN_IN_PROGRESS") {
        // Follow the scan that's already running instead of reporting an error.
        const next = await fetchHistory();
        const running = next?.status === "ready" ? activeScan(next.scans) : null;
        if (running !== null) {
          router.push(reportHref(running));
          return;
        }
        if (next !== null) setState(next);
        setStartError("A scan of this site is already running.");
      } else {
        setStartError(startScanErrorMessage(error));
      }
    } finally {
      setStarting(false);
    }
  }

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-3">
        <Button onClick={() => void scanNow()} busy={starting}>
          {starting ? "Starting…" : "Scan now"}
        </Button>
        <p className="text-xs text-slate-500 dark:text-slate-400">
          Checks headers, TLS, DNS and well-known files. Usually under a minute.
        </p>
      </div>
      {startError === null ? null : <Alert tone="error">{startError}</Alert>}

      {state.status === "loading" ? (
        <p className="text-sm text-slate-500" aria-busy="true">
          Loading scans…
        </p>
      ) : state.status === "error" ? (
        <Alert tone="error">{state.message}</Alert>
      ) : state.scans.length === 0 ? (
        <p className="text-sm text-slate-600 dark:text-slate-400">No scans yet.</p>
      ) : (
        <ul className="divide-y divide-slate-200 dark:divide-slate-800">
          {state.scans.map((scan) => (
            <li key={scan.id}>
              <Link
                href={reportHref(scan)}
                className="flex items-center gap-3 py-2 hover:bg-slate-50 dark:hover:bg-slate-800/50"
              >
                <GradeBadge grade={scan.grade} size="sm" />
                <span className="flex-1 text-sm">
                  <time dateTime={scan.createdAt}>{new Date(scan.createdAt).toLocaleString()}</time>
                  <span className="text-slate-500">
                    {" · "}
                    {scan.trigger === "scheduled" ? "Scheduled" : "Manual"}
                  </span>
                </span>
                <span className="text-xs text-slate-500">
                  {scan.score === null
                    ? SCAN_STATUS_LABELS[scan.status]
                    : `${String(scan.score)}/100`}
                </span>
              </Link>
            </li>
          ))}
        </ul>
      )}
      {state.status === "ready" && state.more ? (
        <p className="text-xs text-slate-500">
          Showing the latest {String(RECENT_SCANS)} scans. Full history and trends come with the
          grade history view.
        </p>
      ) : null}
    </div>
  );
}

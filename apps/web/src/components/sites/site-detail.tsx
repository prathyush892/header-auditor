"use client";

import Link from "next/link";
import { type ReactNode, useCallback, useEffect, useState } from "react";

import { Alert } from "@/components/alert";
import { Button } from "@/components/button";
import { GradeHistory } from "@/components/scans/grade-history";
import { ScanHistory } from "@/components/scans/scan-history";
import { ApiError, describeError, isSiteId, type Site } from "@/lib/api";
import { useSession } from "@/lib/session";
import { siteStatus } from "@/lib/sites";

import { DeleteSite } from "./delete-site";
import { ScheduleControl } from "./schedule-control";
import { SharePanel } from "./share-panel";
import { StatusBadge } from "./status-badge";
import { VerificationPanel } from "./verification-panel";

type DetailState =
  | { readonly status: "loading" }
  | { readonly status: "not-found" }
  | { readonly status: "error"; readonly message: string }
  | { readonly status: "ready"; readonly site: Site };

function Card({ title, children }: { readonly title: string; readonly children: ReactNode }) {
  const headingId = `card-${title.toLowerCase().replace(/[^a-z]+/g, "-")}`;
  return (
    <section
      aria-labelledby={headingId}
      className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900"
    >
      <h2 id={headingId} className="mb-4 text-lg font-semibold">
        {title}
      </h2>
      {children}
    </section>
  );
}

export function SiteDetail({ id }: { readonly id: string }) {
  const { api } = useSession();
  // A malformed id can't name a site: show "not found" without asking the API.
  const [state, setState] = useState<DetailState>(() =>
    isSiteId(id) ? { status: "loading" } : { status: "not-found" },
  );

  /** Fetches the site and returns the state to show; null when the call was cancelled. */
  const fetchSite = useCallback(
    async (signal?: AbortSignal): Promise<DetailState | null> => {
      try {
        const site = await api.getSite(id, signal === undefined ? {} : { signal });
        return { status: "ready", site };
      } catch (error) {
        if (signal?.aborted === true) return null;
        // Someone else's site gets the same 404 as a missing one (by design in the API).
        if (error instanceof ApiError && error.status === 404) return { status: "not-found" };
        return { status: "error", message: describeError(error) };
      }
    },
    [api, id],
  );

  useEffect(() => {
    if (!isSiteId(id)) return undefined;
    const controller = new AbortController();
    void fetchSite(controller.signal).then((next) => {
      if (next !== null && !controller.signal.aborted) setState(next);
    });
    return () => {
      controller.abort();
    };
  }, [fetchSite, id]);

  async function retry() {
    setState({ status: "loading" });
    const next = await fetchSite();
    if (next !== null) setState(next);
  }

  const update = useCallback((site: Site) => {
    setState({ status: "ready", site });
  }, []);

  if (state.status === "loading") {
    return (
      <p className="text-sm text-slate-500" aria-busy="true">
        Loading site…
      </p>
    );
  }
  if (state.status === "not-found") {
    return (
      <div className="flex flex-col items-start gap-3">
        <h1 className="text-2xl font-bold tracking-tight">Site not found</h1>
        <p className="text-sm text-slate-600 dark:text-slate-400">
          It may have been removed, or the link is wrong.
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
        <Alert tone="error">{state.message}</Alert>
        <Button variant="secondary" onClick={() => void retry()}>
          Try again
        </Button>
      </div>
    );
  }

  const { site } = state;
  return (
    <div className="flex flex-col gap-6">
      <div>
        <Link
          href="/dashboard"
          className="text-sm text-slate-500 hover:text-slate-800 dark:hover:text-white"
        >
          ← All sites
        </Link>
        <div className="mt-2 flex flex-wrap items-center gap-3">
          <h1 className="break-all text-2xl font-bold tracking-tight">{site.name}</h1>
          <StatusBadge status={siteStatus(site)} />
        </div>
        <p className="mt-1 break-all text-sm text-slate-600 dark:text-slate-400">{site.url}</p>
      </div>
      <Card title="Scans">
        <ScanHistory site={site} />
      </Card>
      <Card title="Grade history">
        <GradeHistory siteId={site.id} />
      </Card>
      <Card title="Domain ownership">
        <VerificationPanel site={site} onVerified={update} />
      </Card>
      <Card title="Public report">
        <SharePanel site={site} />
      </Card>
      <Card title="Settings">
        <ScheduleControl site={site} onChange={update} />
      </Card>
      <Card title="Danger zone">
        <DeleteSite site={site} />
      </Card>
    </div>
  );
}

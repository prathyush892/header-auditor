"use client";

import Link from "next/link";
import { useCallback, useEffect, useReducer } from "react";

import { Button } from "@/components/button";
import { Alert } from "@/components/alert";
import { describeError } from "@/lib/api";
import { useSession } from "@/lib/session";
import { initialSiteListState, type SiteListAction, siteListReducer } from "@/lib/site-list";
import { SCHEDULE_LABELS, siteStatus } from "@/lib/sites";

import { StatusBadge } from "./status-badge";

export const SITES_PAGE_SIZE = 20;

/** The signed-in user's sites, newest first, with "Load more" pagination. */
export function SiteList() {
  const { api } = useSession();
  const [state, dispatch] = useReducer(siteListReducer, initialSiteListState);

  /** The first page as an action to dispatch; null when the call was cancelled. */
  const fetchFirstPage = useCallback(
    async (signal?: AbortSignal): Promise<SiteListAction | null> => {
      try {
        const page = await api.listSites(
          { limit: SITES_PAGE_SIZE },
          signal === undefined ? {} : { signal },
        );
        return { type: "firstPage", page };
      } catch (error) {
        if (signal?.aborted === true) return null;
        return { type: "failed", message: describeError(error) };
      }
    },
    [api],
  );

  useEffect(() => {
    const controller = new AbortController();
    void fetchFirstPage(controller.signal).then((action) => {
      if (action !== null && !controller.signal.aborted) dispatch(action);
    });
    return () => {
      controller.abort();
    };
  }, [fetchFirstPage]);

  async function reload() {
    dispatch({ type: "reload" });
    const action = await fetchFirstPage();
    if (action !== null) dispatch(action);
  }

  async function loadMore() {
    if (state.status !== "ready" || state.nextCursor === null || state.loadingMore) return;
    const cursor = state.nextCursor;
    dispatch({ type: "loadMore" });
    try {
      const page = await api.listSites({ limit: SITES_PAGE_SIZE, cursor });
      dispatch({ type: "morePage", cursor, page });
    } catch (error) {
      dispatch({ type: "moreFailed", cursor, message: describeError(error) });
    }
  }

  if (state.status === "loading") {
    return (
      <p className="text-sm text-slate-500" aria-busy="true">
        Loading sites…
      </p>
    );
  }

  if (state.status === "error") {
    return (
      <div className="flex flex-col items-start gap-3">
        <Alert tone="error">{state.message}</Alert>
        <Button variant="secondary" onClick={() => void reload()}>
          Try again
        </Button>
      </div>
    );
  }

  if (state.items.length === 0) {
    return (
      <section
        aria-labelledby="sites-empty-heading"
        className="rounded-xl border border-dashed border-slate-300 bg-white p-8 text-center dark:border-slate-700 dark:bg-slate-900"
      >
        <h2 id="sites-empty-heading" className="text-lg font-semibold">
          No sites yet
        </h2>
        <p className="mx-auto mt-2 max-w-md text-sm text-slate-600 dark:text-slate-400">
          Add a site, prove you own its domain with a DNS TXT record, and header-auditor will grade
          its security headers, TLS and DNS on a schedule.
        </p>
        <Link
          href="/dashboard/sites/new"
          className="mt-6 inline-flex rounded-md bg-brand-600 px-4 py-2 text-sm font-medium text-white shadow-sm hover:bg-brand-700"
        >
          Add your first site
        </Link>
      </section>
    );
  }

  return (
    <div className="flex flex-col gap-4">
      <ul className="divide-y divide-slate-200 overflow-hidden rounded-xl border border-slate-200 bg-white dark:divide-slate-800 dark:border-slate-800 dark:bg-slate-900">
        {state.items.map((site) => (
          <li key={site.id}>
            <Link
              href={`/dashboard/sites/${site.id}`}
              className="flex flex-col gap-1 px-4 py-3 hover:bg-slate-50 focus:outline-none focus-visible:bg-slate-50 sm:flex-row sm:items-center sm:justify-between dark:hover:bg-slate-800/60 dark:focus-visible:bg-slate-800/60"
            >
              <span className="min-w-0">
                <span className="block truncate font-medium">{site.name}</span>
                <span className="block truncate text-sm text-slate-500 dark:text-slate-400">
                  {site.url}
                </span>
              </span>
              <span className="flex shrink-0 items-center gap-3 text-xs text-slate-500 dark:text-slate-400">
                <span>{SCHEDULE_LABELS[site.schedule]}</span>
                <StatusBadge status={siteStatus(site)} />
              </span>
            </Link>
          </li>
        ))}
      </ul>
      {state.moreError === null ? null : <Alert tone="error">{state.moreError}</Alert>}
      {state.nextCursor === null ? null : (
        <div>
          <Button variant="secondary" busy={state.loadingMore} onClick={() => void loadMore()}>
            {state.loadingMore ? "Loading…" : "Load more"}
          </Button>
        </div>
      )}
    </div>
  );
}

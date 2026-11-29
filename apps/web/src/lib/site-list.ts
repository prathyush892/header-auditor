/**
 * State for the paginated sites list, as a reducer so the "load more" rules
 * (no duplicates, ignore stale pages, keep what's shown on a failed page) are
 * unit-tested without React.
 */
import type { Site, SitePage } from "./api";

export type SiteListState =
  | { readonly status: "loading" }
  | { readonly status: "error"; readonly message: string }
  | {
      readonly status: "ready";
      readonly items: readonly Site[];
      readonly nextCursor: string | null;
      /** True while the next page is in flight. */
      readonly loadingMore: boolean;
      /** Failure of the last "load more"; the items already shown stay. */
      readonly moreError: string | null;
    };

export type SiteListAction =
  | { readonly type: "reload" }
  | { readonly type: "firstPage"; readonly page: SitePage }
  | { readonly type: "failed"; readonly message: string }
  | { readonly type: "loadMore" }
  /** `cursor` is the one the page was requested with, to drop stale answers. */
  | { readonly type: "morePage"; readonly cursor: string; readonly page: SitePage }
  | { readonly type: "moreFailed"; readonly cursor: string; readonly message: string };

export const initialSiteListState: SiteListState = { status: "loading" };

/** Appends `incoming`, skipping ids already shown (a site added meanwhile shifts pages). */
export function mergeSites(current: readonly Site[], incoming: readonly Site[]): Site[] {
  const seen = new Set(current.map((site) => site.id));
  return [...current, ...incoming.filter((site) => !seen.has(site.id))];
}

export function siteListReducer(state: SiteListState, action: SiteListAction): SiteListState {
  switch (action.type) {
    case "reload":
      return { status: "loading" };
    case "firstPage":
      return {
        status: "ready",
        items: mergeSites([], action.page.items),
        nextCursor: action.page.nextCursor,
        loadingMore: false,
        moreError: null,
      };
    case "failed":
      return { status: "error", message: action.message };
    case "loadMore":
      if (state.status !== "ready" || state.nextCursor === null || state.loadingMore) return state;
      return { ...state, loadingMore: true, moreError: null };
    case "morePage":
      if (state.status !== "ready" || state.nextCursor !== action.cursor) return state;
      return {
        ...state,
        items: mergeSites(state.items, action.page.items),
        nextCursor: action.page.nextCursor,
        loadingMore: false,
      };
    case "moreFailed":
      if (state.status !== "ready" || state.nextCursor !== action.cursor) return state;
      return { ...state, loadingMore: false, moreError: action.message };
  }
}

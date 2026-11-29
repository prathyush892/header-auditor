import { describe, expect, it } from "vitest";

import type { Site } from "@/lib/api";
import {
  initialSiteListState,
  mergeSites,
  type SiteListState,
  siteListReducer,
} from "@/lib/site-list";

function site(n: number): Site {
  const id = `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
  return {
    id,
    name: `Site ${String(n)}`,
    url: `https://s${String(n)}.example.com`,
    schedule: "none",
    nextScanAt: null,
    firstPartyHosts: [],
    verified: false,
    verifiedAt: null,
    verificationToken: "a".repeat(64),
    verificationRecord: null,
    createdAt: "2026-11-28T10:00:00.000Z",
    updatedAt: "2026-11-28T10:00:00.000Z",
  };
}

function ready(items: Site[], nextCursor: string | null): SiteListState {
  return siteListReducer(initialSiteListState, {
    type: "firstPage",
    page: { items, nextCursor },
  });
}

describe("mergeSites", () => {
  it("appends without duplicating ids", () => {
    const merged = mergeSites([site(1), site(2)], [site(2), site(3)]);
    expect(merged.map((s) => s.name)).toEqual(["Site 1", "Site 2", "Site 3"]);
  });
});

describe("siteListReducer", () => {
  it("goes from loading to ready", () => {
    expect(ready([site(1)], "c1")).toEqual({
      status: "ready",
      items: [site(1)],
      nextCursor: "c1",
      loadingMore: false,
      moreError: null,
    });
  });

  it("goes to error and back to loading", () => {
    const failed = siteListReducer(initialSiteListState, { type: "failed", message: "down" });
    expect(failed).toEqual({ status: "error", message: "down" });
    expect(siteListReducer(failed, { type: "reload" })).toEqual({ status: "loading" });
  });

  it("loads more and appends", () => {
    const loading = siteListReducer(ready([site(1)], "c1"), { type: "loadMore" });
    expect(loading).toMatchObject({ loadingMore: true });
    const next = siteListReducer(loading, {
      type: "morePage",
      cursor: "c1",
      page: { items: [site(1), site(2)], nextCursor: null },
    });
    expect(next).toMatchObject({ loadingMore: false, nextCursor: null });
    expect(next.status === "ready" && next.items.length).toBe(2);
  });

  it("ignores loadMore on the last page or while one is in flight", () => {
    const last = ready([site(1)], null);
    expect(siteListReducer(last, { type: "loadMore" })).toBe(last);
    const inFlight = siteListReducer(ready([site(1)], "c1"), { type: "loadMore" });
    expect(siteListReducer(inFlight, { type: "loadMore" })).toBe(inFlight);
    expect(siteListReducer(initialSiteListState, { type: "loadMore" })).toBe(initialSiteListState);
  });

  it("drops a page answered for a stale cursor", () => {
    const state = siteListReducer(ready([site(1)], "c2"), { type: "loadMore" });
    const page = { items: [site(9)], nextCursor: null };
    expect(siteListReducer(state, { type: "morePage", cursor: "c1", page })).toBe(state);
    expect(siteListReducer(state, { type: "moreFailed", cursor: "c1", message: "x" })).toBe(state);
  });

  it("keeps the shown items when loading more fails", () => {
    const state = siteListReducer(ready([site(1)], "c1"), { type: "loadMore" });
    const failed = siteListReducer(state, { type: "moreFailed", cursor: "c1", message: "offline" });
    expect(failed).toMatchObject({
      status: "ready",
      items: [site(1)],
      nextCursor: "c1",
      loadingMore: false,
      moreError: "offline",
    });
    // Retrying clears the error.
    expect(siteListReducer(failed, { type: "loadMore" })).toMatchObject({ moreError: null });
  });
});

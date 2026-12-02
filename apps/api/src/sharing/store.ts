/**
 * Persistence boundary for public share links.
 *
 * Two very different callers use it:
 *
 * - The owner (signed in) turns sharing on, rotates the link or turns it off.
 *   Those methods take the owner's id and are scoped by it, like `SiteStore`.
 * - Anyone on the internet presents a share id. `findPublicReport` is the one
 *   unscoped read in the API, and it is narrow on purpose: it returns only the
 *   fields of `PublicReportRecord`, never a site or scan row.
 */
import { compareNewestFirst, type MemorySiteStore } from "../sites/store.js";
import type { FindingRecord, MemoryScanStore, ScanGrade } from "../scans/store.js";

export interface ShareState {
  /** Null while sharing is off. */
  readonly shareId: string | null;
  /** When the current link was created (rotating resets it). */
  readonly sharedAt: Date | null;
  /** Sharing needs a verified domain. */
  readonly verified: boolean;
}

export type ShareMode =
  /** Turn sharing on; if it already is, keep the current link (idempotent). */
  | "enable"
  /** Replace the current link with `shareId`; the old one stops working at once. */
  | "rotate";

export type SetShareResult =
  | { readonly kind: "ok"; readonly share: ShareState }
  /** The site doesn't exist or belongs to someone else (indistinguishable on purpose). */
  | { readonly kind: "site_not_found" }
  | { readonly kind: "not_verified" }
  /** `rotate` on a site that isn't shared: there is no link to replace. */
  | { readonly kind: "not_shared" };

/** The latest successful scan, reduced to what a public report shows. */
export interface PublicScanRecord {
  readonly grade: ScanGrade;
  readonly score: number;
  readonly finalUrl: string | null;
  readonly engineVersion: string | null;
  readonly createdAt: Date;
  readonly finishedAt: Date | null;
  readonly findings: readonly FindingRecord[];
}

export interface PublicReportRecord {
  /** The site's origin. Its display name is private to the owner. */
  readonly url: string;
  /** Null until the site has a successful scan. */
  readonly scan: PublicScanRecord | null;
}

export interface ShareStore {
  /** Null when the site doesn't exist or belongs to someone else. */
  getShare(ownerId: string, siteId: string): Promise<ShareState | null>;
  /**
   * Sets the share id to `shareId` at `at`, under the rules of `mode`. The
   * checks and the write are one conditional update, so a concurrent
   * enable can't overwrite a link another request just created.
   */
  setShare(
    ownerId: string,
    siteId: string,
    mode: ShareMode,
    shareId: string,
    at: Date,
  ): Promise<SetShareResult>;
  /** Turns sharing off (idempotent). Null when the site isn't the owner's. */
  disableShare(ownerId: string, siteId: string): Promise<ShareState | null>;
  /**
   * The report behind a share id, or null when no verified site carries it.
   * The latest *successful* scan is shown: a failed or running scan never
   * replaces a good public report with an error page.
   */
  findPublicReport(shareId: string): Promise<PublicReportRecord | null>;
}

/** Decides the result once the conditional write has (or hasn't) happened. */
export function setShareOutcome(state: ShareState | null, mode: ShareMode): SetShareResult {
  if (state === null) return { kind: "site_not_found" };
  if (!state.verified) return { kind: "not_verified" };
  if (mode === "rotate" && state.shareId === null) return { kind: "not_shared" };
  return { kind: "ok", share: state };
}

interface MemoryShare {
  readonly shareId: string;
  readonly sharedAt: Date;
}

/**
 * In-process store for tests and dev-api, reading sites and scans from the
 * memory stores so ownership, verification and deletes behave like SQL.
 */
export class MemoryShareStore implements ShareStore {
  private readonly shares = new Map<string, MemoryShare>();

  constructor(
    private readonly sites: MemorySiteStore,
    private readonly scans: MemoryScanStore,
  ) {}

  async getShare(ownerId: string, siteId: string): Promise<ShareState | null> {
    const site = await this.sites.findSite(ownerId, siteId);
    if (site === null) return null;
    const share = this.shares.get(siteId);
    return {
      shareId: share?.shareId ?? null,
      sharedAt: share?.sharedAt ?? null,
      verified: site.verifiedAt !== null,
    };
  }

  async setShare(
    ownerId: string,
    siteId: string,
    mode: ShareMode,
    shareId: string,
    at: Date,
  ): Promise<SetShareResult> {
    const before = await this.getShare(ownerId, siteId);
    // No await from here to the write, so the check and the write are atomic.
    const shared = before !== null && before.shareId !== null;
    if (before?.verified === true && (mode === "rotate" ? shared : !shared)) {
      if ([...this.shares.values()].some((s) => s.shareId === shareId)) {
        throw new Error("share id already in use");
      }
      this.shares.set(siteId, { shareId, sharedAt: at });
    }
    return setShareOutcome(await this.getShare(ownerId, siteId), mode);
  }

  async disableShare(ownerId: string, siteId: string): Promise<ShareState | null> {
    if ((await this.sites.findSite(ownerId, siteId)) === null) return null;
    this.shares.delete(siteId);
    return this.getShare(ownerId, siteId);
  }

  findPublicReport(shareId: string): Promise<PublicReportRecord | null> {
    const entry = [...this.shares.entries()].find(([, s]) => s.shareId === shareId);
    // Looked up afresh, so a deleted site's link dies with it, like the SQL row.
    const site = entry === undefined ? undefined : this.sites.all().find((s) => s.id === entry[0]);
    if (site === undefined || site.verifiedAt === null) return Promise.resolve(null);
    const [latest] = this.scans
      .all()
      .filter((scan) => scan.siteId === site.id && scan.status === "SUCCEEDED")
      .sort(compareNewestFirst);
    if (latest === undefined || latest.grade === null || latest.score === null) {
      return Promise.resolve({ url: site.url, scan: null });
    }
    return Promise.resolve({
      url: site.url,
      scan: {
        grade: latest.grade,
        score: latest.score,
        finalUrl: latest.finalUrl,
        engineVersion: latest.engineVersion,
        createdAt: latest.createdAt,
        finishedAt: latest.finishedAt,
        findings: [...latest.findings].sort((a, b) => a.position - b.position),
      },
    });
  }

  /** Test helper: the share id currently stored for a site. */
  shareIdOf(siteId: string): string | null {
    return this.shares.get(siteId)?.shareId ?? null;
  }
}

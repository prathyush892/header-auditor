/**
 * `ShareStore` backed by PostgreSQL through Prisma, typed structurally like
 * the other stores (tests pass the real generated client).
 *
 * Owner methods filter on `ownerId` in SQL. `setShare` is a single
 * conditional `updateMany`: the WHERE clause carries every rule (owner,
 * verified, shared or not), so there is no read-then-write race, and the
 * database's CHECK constraints back the same rules up.
 */
import type { FindingRecord, ScanGrade } from "../scans/store.js";
import {
  type PublicReportRecord,
  setShareOutcome,
  type ShareState,
  type ShareStore,
} from "./store.js";

interface ShareRow {
  shareId: string | null;
  sharedAt: Date | null;
  verifiedAt: Date | null;
}

interface ShareSelect {
  shareId: true;
  sharedAt: true;
  verifiedAt: true;
}

const SHARE_SELECT: ShareSelect = { shareId: true, sharedAt: true, verifiedAt: true };

interface SetShareWhere {
  id: string;
  ownerId: string;
  verifiedAt: { not: null };
  shareId: null | { not: null };
}

interface SiteDelegate {
  findFirst(args: {
    where: { id: string; ownerId: string };
    select: ShareSelect;
  }): PromiseLike<ShareRow | null>;
  findUnique(args: {
    where: { shareId: string };
    select: { id: true; url: true; verifiedAt: true };
  }): PromiseLike<{ id: string; url: string; verifiedAt: Date | null } | null>;
  updateMany(args: {
    where: SetShareWhere | { id: string; ownerId: string };
    data: { shareId: string | null; sharedAt: Date | null };
  }): PromiseLike<{ count: number }>;
}

interface PublicFindingSelect {
  category: true;
  check: true;
  status: true;
  detail: true;
  weight: true;
  score: true;
  recommendation: true;
  position: true;
}

const PUBLIC_FINDING_SELECT: PublicFindingSelect = {
  category: true,
  check: true,
  status: true,
  detail: true,
  weight: true,
  score: true,
  recommendation: true,
  position: true,
};

interface PublicScanSelect {
  grade: true;
  score: true;
  finalUrl: true;
  engineVersion: true;
  createdAt: true;
  finishedAt: true;
  findings: { select: PublicFindingSelect; orderBy: { position: "asc" } };
}

interface PublicScanRow {
  grade: ScanGrade | null;
  score: number | null;
  finalUrl: string | null;
  engineVersion: string | null;
  createdAt: Date;
  finishedAt: Date | null;
  findings: FindingRecord[];
}

interface ScanDelegate {
  findFirst(args: {
    where: { siteId: string; status: "SUCCEEDED" };
    orderBy: [{ createdAt: "desc" }, { id: "desc" }];
    select: PublicScanSelect;
  }): PromiseLike<PublicScanRow | null>;
}

export interface PrismaShareClient {
  readonly site: SiteDelegate;
  readonly scan: ScanDelegate;
}

function toState(row: ShareRow | null): ShareState | null {
  if (row === null) return null;
  return { shareId: row.shareId, sharedAt: row.sharedAt, verified: row.verifiedAt !== null };
}

export function createPrismaShareStore(client: PrismaShareClient): ShareStore {
  async function getShare(ownerId: string, siteId: string): Promise<ShareState | null> {
    return toState(
      await client.site.findFirst({ where: { id: siteId, ownerId }, select: SHARE_SELECT }),
    );
  }

  return {
    getShare,

    async setShare(ownerId, siteId, mode, shareId, at) {
      await client.site.updateMany({
        where: {
          id: siteId,
          ownerId,
          verifiedAt: { not: null },
          // enable: only if no link exists yet (keeps it stable on repeat calls).
          // rotate: only if one does (there must be a link to replace).
          shareId: mode === "rotate" ? { not: null } : null,
        },
        data: { shareId, sharedAt: at },
      });
      // Whatever the update did, the row as it now is decides the answer.
      return setShareOutcome(await getShare(ownerId, siteId), mode);
    },

    async disableShare(ownerId, siteId) {
      await client.site.updateMany({
        where: { id: siteId, ownerId },
        data: { shareId: null, sharedAt: null },
      });
      return getShare(ownerId, siteId);
    },

    async findPublicReport(shareId): Promise<PublicReportRecord | null> {
      const site = await client.site.findUnique({
        where: { shareId },
        select: { id: true, url: true, verifiedAt: true },
      });
      if (site === null || site.verifiedAt === null) return null;
      const scan = await client.scan.findFirst({
        where: { siteId: site.id, status: "SUCCEEDED" },
        orderBy: [{ createdAt: "desc" }, { id: "desc" }],
        select: {
          grade: true,
          score: true,
          finalUrl: true,
          engineVersion: true,
          createdAt: true,
          finishedAt: true,
          findings: { select: PUBLIC_FINDING_SELECT, orderBy: { position: "asc" } },
        },
      });
      // A succeeded scan always has both (CHECK constraint); the guard keeps the types honest.
      if (scan === null || scan.grade === null || scan.score === null)
        return { url: site.url, scan: null };
      return {
        url: site.url,
        scan: {
          grade: scan.grade,
          score: scan.score,
          finalUrl: scan.finalUrl,
          engineVersion: scan.engineVersion,
          createdAt: scan.createdAt,
          finishedAt: scan.finishedAt,
          findings: scan.findings,
        },
      };
    },
  };
}

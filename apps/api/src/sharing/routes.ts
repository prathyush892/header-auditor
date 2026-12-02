/**
 * Public share links (roadmap step 22).
 *
 * Owner routes, signed in and owner-scoped like /sites:
 *
 *   GET    /sites/:id/share         sharing state
 *   PUT    /sites/:id/share         turn sharing on (idempotent: keeps an existing link)
 *   POST   /sites/:id/share/rotate  new link; the old one stops working at once
 *   DELETE /sites/:id/share         turn sharing off (204, idempotent)
 *
 * Public routes, no session needed, rate-limited per IP:
 *
 *   GET /public/reports/:shareId       latest successful scan, redacted
 *   GET /public/badges/:shareId.svg    embeddable grade badge
 *
 * Every way a share id can fail (malformed, never issued, rotated away,
 * sharing turned off, site deleted) gives the same 404, so a response never
 * tells a guesser which ids used to exist.
 */
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { z } from "zod";

import { requireAuth } from "../auth/plugin.js";
import { MemoryRateLimiter, type RateLimiter } from "../auth/rate-limit.js";
import type { SharingConfig } from "../config.js";
import { AppError } from "../errors.js";
import type { PublicFinding } from "../scans/routes.js";
import { isUuid } from "../sites/routes.js";
import { type BadgeState, renderBadge } from "./badge.js";
import type { PublicReportRecord, SetShareResult, ShareState, ShareStore } from "./store.js";
import { generateShareId, isShareId } from "./token.js";

export interface SharingOptions {
  readonly store: ShareStore;
  /** Defaults to an in-process limiter using `sharing.rateLimit.windowMs`. */
  readonly rateLimiter?: RateLimiter;
  /** Injected in tests to get predictable ids. */
  readonly generateId?: () => string;
  readonly now?: () => Date;
}

export interface PublicShare {
  readonly enabled: boolean;
  /** The unguessable part of the public links; null while sharing is off. */
  readonly shareId: string | null;
  readonly sharedAt: string | null;
  /** Sharing can only be turned on for a verified site. */
  readonly verified: boolean;
}

/**
 * What anyone with the link sees. Deliberately narrower than the owner's
 * view: no site or scan ids, no site name, no raw engine report, no failure
 * reasons, and no requested URL.
 */
export interface PublicReport {
  readonly url: string;
  readonly scan: {
    readonly grade: NonNullable<PublicReportRecord["scan"]>["grade"];
    readonly score: number;
    readonly finalUrl: string | null;
    readonly engineVersion: string | null;
    readonly createdAt: string;
    readonly finishedAt: string | null;
    readonly findings: readonly PublicFinding[];
  } | null;
}

export const BADGE_SUFFIX = ".svg";
export const BADGE_CONTENT_TYPE = "image/svg+xml; charset=utf-8";

export function toPublicShare(share: ShareState): PublicShare {
  return {
    enabled: share.shareId !== null,
    shareId: share.shareId,
    sharedAt: share.sharedAt?.toISOString() ?? null,
    verified: share.verified,
  };
}

export function toPublicReport(record: PublicReportRecord): PublicReport {
  const { scan } = record;
  return {
    url: record.url,
    scan:
      scan === null
        ? null
        : {
            grade: scan.grade,
            score: scan.score,
            finalUrl: scan.finalUrl,
            engineVersion: scan.engineVersion,
            createdAt: scan.createdAt.toISOString(),
            finishedAt: scan.finishedAt?.toISOString() ?? null,
            findings: scan.findings.map((f) => ({
              category: f.category.toLowerCase() as PublicFinding["category"],
              check: f.check,
              status: f.status.toLowerCase() as PublicFinding["status"],
              detail: f.detail,
              weight: f.weight,
              score: f.score,
              recommendation: f.recommendation,
            })),
          },
  };
}

export function badgeStateFor(record: PublicReportRecord | null): BadgeState {
  if (record === null) return { kind: "not-found" };
  if (record.scan === null) return { kind: "no-scan" };
  return { kind: "graded", grade: record.scan.grade, score: record.scan.score };
}

/** `abc….svg` → `abc…`; null for anything that isn't a well-formed badge file name. */
export function shareIdFromBadgeFile(file: string): string | null {
  if (!file.endsWith(BADGE_SUFFIX)) return null;
  const id = file.slice(0, -BADGE_SUFFIX.length);
  return isShareId(id) ? id : null;
}

const siteParams = z.object({ id: z.string() });
const reportParams = z.object({ shareId: z.string() });
const badgeParams = z.object({ file: z.string() });
/** These routes take no options; reject a body rather than ignore one a client thinks matters. */
const emptyBody = z.union([z.undefined(), z.null(), z.strictObject({})]);

function siteNotFound(): AppError {
  return new AppError(404, "SITE_NOT_FOUND", "Site not found");
}

function reportNotFound(): AppError {
  return new AppError(404, "REPORT_NOT_FOUND", "Report not found");
}

function siteIdFrom(request: FastifyRequest): string {
  const id = siteParams.parse(request.params).id.toLowerCase();
  if (!isUuid(id)) throw siteNotFound();
  return id;
}

function shareOrThrow(result: SetShareResult): ShareState {
  switch (result.kind) {
    case "ok":
      return result.share;
    case "site_not_found":
      throw siteNotFound();
    case "not_verified":
      throw new AppError(
        409,
        "SITE_NOT_VERIFIED",
        "Verify ownership of this domain before sharing its report",
      );
    case "not_shared":
      throw new AppError(409, "SHARING_DISABLED", "Sharing is off for this site; turn it on first");
  }
}

export function registerShareRoutes(
  app: FastifyInstance,
  config: SharingConfig,
  options: SharingOptions,
): void {
  const { store } = options;
  const generateId = options.generateId ?? generateShareId;
  const now = options.now ?? (() => new Date());
  const limiter =
    options.rateLimiter ?? new MemoryRateLimiter({ windowMs: config.rateLimit.windowMs });

  app.get("/sites/:id/share", async (request): Promise<PublicShare> => {
    const { user } = requireAuth(request);
    const share = await store.getShare(user.id, siteIdFrom(request));
    if (share === null) throw siteNotFound();
    return toPublicShare(share);
  });

  app.put("/sites/:id/share", async (request): Promise<PublicShare> => {
    const { user } = requireAuth(request);
    const siteId = siteIdFrom(request);
    emptyBody.parse(request.body);
    const share = shareOrThrow(
      await store.setShare(user.id, siteId, "enable", generateId(), now()),
    );
    request.log.info({ userId: user.id, siteId }, "site sharing enabled");
    return toPublicShare(share);
  });

  app.post("/sites/:id/share/rotate", async (request): Promise<PublicShare> => {
    const { user } = requireAuth(request);
    const siteId = siteIdFrom(request);
    emptyBody.parse(request.body);
    const share = shareOrThrow(
      await store.setShare(user.id, siteId, "rotate", generateId(), now()),
    );
    request.log.info({ userId: user.id, siteId }, "site share link rotated");
    return toPublicShare(share);
  });

  app.delete("/sites/:id/share", async (request, reply) => {
    const { user } = requireAuth(request);
    const siteId = siteIdFrom(request);
    if ((await store.disableShare(user.id, siteId)) === null) throw siteNotFound();
    request.log.info({ userId: user.id, siteId }, "site sharing disabled");
    return reply.status(204).send();
  });

  /** Counts the request against the caller's IP; throws 429 past the limit. */
  async function limitPublic(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    const decision = await limiter.consume(`public:ip:${request.ip}`, config.rateLimit.perIp);
    if (decision.allowed) return;
    void reply.header("retry-after", String(Math.max(1, Math.ceil(decision.retryAfterMs / 1_000))));
    throw new AppError(429, "RATE_LIMITED", "Too many requests. Try again later.");
  }

  app.get("/public/reports/:shareId", async (request, reply): Promise<PublicReport> => {
    await limitPublic(request, reply);
    const { shareId } = reportParams.parse(request.params);
    // Malformed ids never reach the database.
    const record = isShareId(shareId) ? await store.findPublicReport(shareId) : null;
    if (record === null) throw reportNotFound();
    // The baseline `no-store` stays: turning sharing off must take effect at once.
    return toPublicReport(record);
  });

  app.get("/public/badges/:file", async (request, reply) => {
    await limitPublic(request, reply);
    const shareId = shareIdFromBadgeFile(badgeParams.parse(request.params).file);
    const record = shareId === null ? null : await store.findPublicReport(shareId);
    const state = badgeStateFor(record);
    // Badges are meant to be embedded on other sites (a README, a status
    // page), so this one response opts out of the same-origin CORP default.
    void reply.header("cross-origin-resource-policy", "cross-origin");
    void reply.header(
      "cache-control",
      state.kind === "not-found" || config.badgeMaxAgeSeconds === 0
        ? "no-store"
        : `public, max-age=${String(config.badgeMaxAgeSeconds)}`,
    );
    // A dead link still renders as an image ("not found"), not a broken icon,
    // but with a 404 status so tools that check links notice.
    return reply
      .status(state.kind === "not-found" ? 404 : 200)
      .type(BADGE_CONTENT_TYPE)
      .send(renderBadge(state));
  });
}

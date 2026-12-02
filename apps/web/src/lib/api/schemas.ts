/**
 * Runtime schemas for what the API sends back.
 *
 * TypeScript types disappear at runtime, so a type alone can't tell us the API
 * actually returned a user. Every response the client hands to the UI is
 * parsed here first; if the API and the dashboard drift apart (a renamed
 * field, a deploy of one without the other), the client fails loudly with
 * `ApiResponseError` instead of rendering `undefined`. The contract test runs
 * these schemas against the real API so drift is caught in CI, not in prod.
 */
import { z } from "zod";

const isoDate = z.iso.datetime({ offset: true });

export const userSchema = z.object({
  id: z.string().min(1),
  email: z.string().min(1),
  createdAt: isoDate,
});

/** Body of `POST /auth/register` and `POST /auth/login`. */
export const sessionResponseSchema = z.object({
  user: userSchema,
  csrfToken: z.string().min(1),
  expiresAt: isoDate,
});

/** Body of `GET /auth/session`. */
export const currentSessionSchema = sessionResponseSchema.extend({
  idleExpiresAt: isoDate,
});

/** Body of `GET /health`. */
export const healthSchema = z.object({
  status: z.literal("ok"),
  uptimeSeconds: z.number().int().nonnegative(),
});

/** `none` | `daily` | `weekly`, as the API spells them. */
export const SCHEDULES = ["none", "daily", "weekly"] as const;
export const scheduleSchema = z.enum(SCHEDULES);

/** The DNS record that proves control of a site's hostname (apps/api/src/verification). */
export const verificationRecordSchema = z.object({
  name: z.string().min(1),
  type: z.literal("TXT"),
  value: z.string().min(1),
});

/** One site, as `GET /sites/:id`, `POST /sites` and `POST /sites/:id/verify` return it. */
export const siteSchema = z.object({
  id: z.string().min(1),
  name: z.string().min(1),
  url: z.url({ protocol: /^https?$/ }),
  schedule: scheduleSchema,
  nextScanAt: isoDate.nullable(),
  firstPartyHosts: z.array(z.string()),
  verified: z.boolean(),
  verifiedAt: isoDate.nullable(),
  verificationToken: z.string().min(1),
  /** Null when the host can't be verified over DNS (an IP address, localhost). */
  verificationRecord: verificationRecordSchema.nullable(),
  createdAt: isoDate,
  updatedAt: isoDate,
});

/** Body of `GET /sites`: newest first, `nextCursor` null on the last page. */
export const sitePageSchema = z.object({
  items: z.array(siteSchema),
  nextCursor: z.string().min(1).nullable(),
});

/** Scan lifecycle, as `GET /sites/:id/scans/:scanId` spells it (apps/api/src/scans). */
export const SCAN_STATUSES = ["queued", "running", "succeeded", "failed"] as const;
export const scanStatusSchema = z.enum(SCAN_STATUSES);
export const SCAN_TRIGGERS = ["manual", "scheduled"] as const;
export const GRADES = ["A", "B", "C", "D", "F"] as const;
export const gradeSchema = z.enum(GRADES);

/** Which part of the engine produced a finding. */
export const FINDING_CATEGORIES = ["headers", "tls", "content", "dns", "well_known"] as const;
export const findingCategorySchema = z.enum(FINDING_CATEGORIES);
export const FINDING_STATUSES = ["pass", "warn", "fail", "info"] as const;
export const findingStatusSchema = z.enum(FINDING_STATUSES);

/** A check's result. Same invariant as core's `makeFinding`: 0 <= score <= weight. */
export const findingSchema = z
  .object({
    category: findingCategorySchema,
    check: z.string().min(1),
    status: findingStatusSchema,
    detail: z.string(),
    weight: z.number().int().nonnegative(),
    score: z.number().int().nonnegative(),
    recommendation: z.string(),
  })
  .refine((f) => f.score <= f.weight, { message: "score must not exceed weight", path: ["score"] });

/** One scan without its findings, as the history endpoint lists it. */
export const scanSchema = z.object({
  id: z.string().min(1),
  siteId: z.string().min(1),
  status: scanStatusSchema,
  trigger: z.enum(SCAN_TRIGGERS),
  requestedUrl: z.url({ protocol: /^https?$/ }),
  finalUrl: z.url({ protocol: /^https?$/ }).nullable(),
  httpStatus: z.number().int().min(100).max(599).nullable(),
  score: z.number().int().min(0).max(100).nullable(),
  grade: gradeSchema.nullable(),
  engineVersion: z.string().nullable(),
  /** User-safe reason when the scan failed (fixed strings from the worker). */
  error: z.string().nullable(),
  createdAt: isoDate,
  startedAt: isoDate.nullable(),
  finishedAt: isoDate.nullable(),
});

/** Body of `GET /sites/:id/scans`: newest first. */
export const scanPageSchema = z.object({
  items: z.array(scanSchema),
  nextCursor: z.string().min(1).nullable(),
});

/** Body of `GET /sites/:id/scans/:scanId`: the summary plus findings in engine order. */
export const scanDetailSchema = scanSchema.extend({
  /** Full engine output; the dashboard renders `findings` and treats this as opaque. */
  report: z.unknown(),
  findings: z.array(findingSchema),
});

/** Body of `GET|PUT /sites/:id/share` and `POST /sites/:id/share/rotate`. */
export const shareSchema = z
  .object({
    enabled: z.boolean(),
    /** 32 random bytes, base64url; null while sharing is off. */
    shareId: z
      .string()
      .regex(/^[A-Za-z0-9_-]{43}$/)
      .nullable(),
    sharedAt: isoDate.nullable(),
    verified: z.boolean(),
  })
  .refine((s) => s.enabled === (s.shareId !== null), {
    message: "enabled must match shareId",
    path: ["enabled"],
  });

/**
 * Body of `GET /public/reports/:shareId`: what anyone with the link sees. No
 * ids, no site name, no raw engine report (apps/api/src/sharing/routes.ts).
 */
export const publicReportSchema = z.object({
  url: z.url({ protocol: /^https?$/ }),
  /** Null until the site has a successful scan. */
  scan: z
    .object({
      grade: gradeSchema,
      score: z.number().int().min(0).max(100),
      finalUrl: z.url({ protocol: /^https?$/ }).nullable(),
      engineVersion: z.string().nullable(),
      createdAt: isoDate,
      finishedAt: isoDate.nullable(),
      findings: z.array(findingSchema),
    })
    .nullable(),
});

/** The one error shape every API failure uses (see apps/api/src/errors.ts). */
export const errorBodySchema = z.object({
  error: z.object({
    code: z.string().min(1),
    message: z.string(),
    requestId: z.string(),
    details: z.array(z.object({ path: z.string(), message: z.string() })).optional(),
  }),
});

export type User = z.infer<typeof userSchema>;
export type SessionResponse = z.infer<typeof sessionResponseSchema>;
export type CurrentSession = z.infer<typeof currentSessionSchema>;
export type Health = z.infer<typeof healthSchema>;
export type Schedule = z.infer<typeof scheduleSchema>;
export type VerificationRecord = z.infer<typeof verificationRecordSchema>;
export type Site = z.infer<typeof siteSchema>;
export type SitePage = z.infer<typeof sitePageSchema>;
export type ScanStatus = z.infer<typeof scanStatusSchema>;
export type Grade = z.infer<typeof gradeSchema>;
export type FindingCategory = z.infer<typeof findingCategorySchema>;
export type FindingStatus = z.infer<typeof findingStatusSchema>;
export type ScanFinding = z.infer<typeof findingSchema>;
export type Scan = z.infer<typeof scanSchema>;
export type ScanPage = z.infer<typeof scanPageSchema>;
export type ScanDetail = z.infer<typeof scanDetailSchema>;
export type Share = z.infer<typeof shareSchema>;
export type PublicReport = z.infer<typeof publicReportSchema>;
export type ErrorBody = z.infer<typeof errorBodySchema>;
export type ErrorDetail = NonNullable<ErrorBody["error"]["details"]>[number];

export interface Credentials {
  readonly email: string;
  readonly password: string;
}

/** What the add-site form sends. The API normalises the URL to an origin. */
export interface NewSite {
  readonly name: string;
  readonly url: string;
}

/** Fields the dashboard may change on a site. The URL is immutable. */
export interface SiteChanges {
  readonly name?: string;
  readonly schedule?: Schedule;
}

/** Cursor pagination options shared by `GET /sites` and `GET /sites/:id/scans`. */
export interface ListSitesOptions {
  /** 1-100; the API defaults to 20. */
  readonly limit?: number;
  /** `nextCursor` from the previous page. */
  readonly cursor?: string;
}

export type ListScansOptions = ListSitesOptions;

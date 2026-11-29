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

export interface ListSitesOptions {
  /** 1-100; the API defaults to 20. */
  readonly limit?: number;
  /** `nextCursor` from the previous page. */
  readonly cursor?: string;
}

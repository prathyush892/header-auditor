/**
 * Reviewed risk acceptances: "we know about GHSA-x in package y, here is
 * why it doesn't block us, and here is the date we look at it again".
 *
 * Every exception must carry a reason and an expiry no more than
 * MAX_EXCEPTION_DAYS ahead. Once it expires it stops suppressing anything,
 * so an accepted risk can't quietly become permanent.
 */
import { z } from "zod";

import { InputError } from "./errors.js";
import { findingIds, type VulnFinding } from "./finding.js";
import { parseWith } from "./parsers/shared.js";

export const MAX_EXCEPTION_DAYS = 90;
const MIN_REASON_LENGTH = 20;
const DAY_MS = 86_400_000;

const ISO_DATE = /^(\d{4})-(\d{2})-(\d{2})$/;

/** A real calendar date in YYYY-MM-DD form (rejects 2026-02-30). */
export function isIsoDate(value: string): boolean {
  const match = ISO_DATE.exec(value);
  if (match === null) return false;
  const date = new Date(`${value}T00:00:00Z`);
  return !Number.isNaN(date.getTime()) && date.toISOString().slice(0, 10) === value;
}

const exceptionSchema = z
  .object({
    id: z
      .string()
      .regex(
        /^[A-Za-z0-9][A-Za-z0-9._:-]{2,99}$/,
        "must be an advisory id such as GHSA-xxxx-xxxx-xxxx or CVE-2026-1234",
      ),
    package: z.string().min(1).max(214).optional(),
    reason: z
      .string()
      .trim()
      .min(
        MIN_REASON_LENGTH,
        `must explain the decision (at least ${String(MIN_REASON_LENGTH)} characters)`,
      ),
    expires: z.string().refine(isIsoDate, "must be a date in YYYY-MM-DD form"),
  })
  .strict();

const fileSchema = z
  .object({
    $comment: z.string().optional(),
    exceptions: z.array(exceptionSchema),
  })
  .strict();

export type VulnException = z.infer<typeof exceptionSchema>;

/** Today as YYYY-MM-DD in UTC. */
export function isoDay(now: Date): string {
  return now.toISOString().slice(0, 10);
}

function daysBetween(fromIso: string, toIso: string): number {
  return Math.round(
    (Date.parse(`${toIso}T00:00:00Z`) - Date.parse(`${fromIso}T00:00:00Z`)) / DAY_MS,
  );
}

function exceptionKey(exception: VulnException): string {
  return `${exception.id.toUpperCase()}|${exception.package ?? "*"}`;
}

/**
 * Validate the exceptions file. Structural problems, duplicates and expiries
 * further out than MAX_EXCEPTION_DAYS are errors (exit 2): a broken policy
 * file must be fixed, not skipped.
 */
export function parseExceptions(raw: unknown, now: Date): VulnException[] {
  const { exceptions } = parseWith(fileSchema, raw, "exceptions");
  const today = isoDay(now);
  const seen = new Set<string>();
  for (const exception of exceptions) {
    const key = exceptionKey(exception);
    if (seen.has(key)) {
      throw new InputError(`duplicate exception for ${exception.id}`);
    }
    seen.add(key);
    if (daysBetween(today, exception.expires) > MAX_EXCEPTION_DAYS) {
      throw new InputError(
        `exception for ${exception.id} expires ${exception.expires}, more than ` +
          `${String(MAX_EXCEPTION_DAYS)} days from ${today}; re-review it sooner`,
      );
    }
  }
  return exceptions;
}

/** An exception is in force through the end of its expiry day (UTC). */
export function isExpired(exception: VulnException, now: Date): boolean {
  return exception.expires < isoDay(now);
}

export function exceptionMatches(exception: VulnException, finding: VulnFinding): boolean {
  if (!findingIds(finding).has(exception.id.toUpperCase())) return false;
  return exception.package === undefined || exception.package === finding.package;
}

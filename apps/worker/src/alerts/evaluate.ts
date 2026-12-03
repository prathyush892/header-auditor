/**
 * Decides which alert rules fire for one finished scan. Pure: no I/O, no
 * clock (the caller passes `now`), so every rule is a table-driven test.
 *
 * Each planned alert carries a dedupe key, which the store turns into a
 * unique (rule, key) row before anything is sent:
 *
 * - GRADE_DROP is keyed by the scan. One scan can only drop once, so a
 *   retried job can't send the same drop twice, and the *next* drop (a later
 *   scan) is a new alert.
 * - CERT_EXPIRY is keyed by the certificate's expiry time. A daily scan of
 *   the same certificate inside the warning window alerts once, not every
 *   day; a renewed certificate has a new expiry, so its own warning (if it
 *   is ever needed) is a new alert.
 */
import type { Grade } from "../store.js";

export type AlertKind = "GRADE_DROP" | "CERT_EXPIRY";
export type AlertChannel = "EMAIL" | "WEBHOOK";

export interface AlertRule {
  readonly id: string;
  readonly kind: AlertKind;
  readonly channel: AlertChannel;
  /** Lower-case email address or https URL. */
  readonly target: string;
  /** Set exactly for CERT_EXPIRY. */
  readonly certExpiryDays: number | null;
  /** Set exactly for WEBHOOK. */
  readonly webhookSecret: string | null;
}

export interface GradedScan {
  readonly scanId: string;
  readonly grade: Grade;
  readonly score: number;
}

export interface CertificateFacts {
  readonly validTo: Date;
  readonly subjectCommonName: string | undefined;
  readonly issuer: string | undefined;
}

export interface ScanOutcome {
  readonly current: GradedScan & { readonly finishedAt: Date };
  /** The site's previous successful scan; null for its first one. */
  readonly previous: GradedScan | null;
  /** Leaf certificate when the TLS check ran; null for http sites or a failed probe. */
  readonly certificate: CertificateFacts | null;
}

export type AlertEvent =
  | {
      readonly type: "grade_drop";
      readonly current: GradedScan;
      readonly previous: GradedScan;
    }
  | {
      readonly type: "cert_expiry";
      readonly scanId: string;
      readonly certificate: CertificateFacts;
      /** Whole days until expiry, rounded down; negative once expired. */
      readonly daysLeft: number;
      readonly expired: boolean;
    };

export interface PlannedAlert {
  readonly rule: AlertRule;
  readonly dedupeKey: string;
  readonly event: AlertEvent;
}

/** Best first. */
export const GRADE_ORDER: readonly Grade[] = ["A", "B", "C", "D", "F"];
const DAY_MS = 86_400_000;

/** True when `current` is a strictly worse letter than `previous`. */
export function isGradeDrop(previous: Grade, current: Grade): boolean {
  return GRADE_ORDER.indexOf(current) > GRADE_ORDER.indexOf(previous);
}

/** Whole days from `now` to `validTo`, rounded down (an expiry 36 h away is 1 day). */
export function daysUntil(validTo: Date, now: Date): number {
  return Math.floor((validTo.getTime() - now.getTime()) / DAY_MS);
}

function gradeDrop(rule: AlertRule, outcome: ScanOutcome): PlannedAlert | null {
  const { current, previous } = outcome;
  if (previous === null || !isGradeDrop(previous.grade, current.grade)) return null;
  return {
    rule,
    dedupeKey: `grade-drop:${current.scanId}`,
    event: {
      type: "grade_drop",
      current: { scanId: current.scanId, grade: current.grade, score: current.score },
      previous,
    },
  };
}

function certExpiry(rule: AlertRule, outcome: ScanOutcome, now: Date): PlannedAlert | null {
  const { certificate } = outcome;
  if (certificate === null || rule.certExpiryDays === null) return null;
  if (Number.isNaN(certificate.validTo.getTime())) return null;
  const remainingMs = certificate.validTo.getTime() - now.getTime();
  if (remainingMs > rule.certExpiryDays * DAY_MS) return null;
  return {
    rule,
    dedupeKey: `cert-expiry:${certificate.validTo.toISOString()}`,
    event: {
      type: "cert_expiry",
      scanId: outcome.current.scanId,
      certificate,
      daysLeft: daysUntil(certificate.validTo, now),
      expired: remainingMs <= 0,
    },
  };
}

/** The alerts that `rules` produce for this scan, in rule order. */
export function planAlerts(
  rules: readonly AlertRule[],
  outcome: ScanOutcome,
  now: Date,
): PlannedAlert[] {
  return rules.flatMap((rule) => {
    const planned =
      rule.kind === "GRADE_DROP" ? gradeDrop(rule, outcome) : certExpiry(rule, outcome, now);
    return planned === null ? [] : [planned];
  });
}

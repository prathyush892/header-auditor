/**
 * What an alert says: one JSON document for webhooks and a plain-text email
 * built from the same facts.
 *
 * The site name is the only free text in an alert and it was typed by the
 * owner. It is stripped of control characters (CR/LF in a mail subject is
 * header injection) and capped, and emails are plain text only, so there is
 * no markup to escape or to inject.
 */
import type { AlertEvent, PlannedAlert } from "./evaluate.js";

export interface AlertSite {
  readonly id: string;
  readonly name: string;
  /** The scanned origin, e.g. https://example.com */
  readonly url: string;
}

export const WEBHOOK_PAYLOAD_VERSION = 1;
const NAME_MAX_LENGTH = 100;

export interface WebhookPayload {
  readonly version: typeof WEBHOOK_PAYLOAD_VERSION;
  /** Same value as the X-Header-Auditor-Delivery header; receivers can dedupe on it. */
  readonly deliveryId: string;
  readonly type: AlertEvent["type"];
  readonly occurredAt: string;
  readonly site: AlertSite;
  readonly scan: { readonly id: string; readonly grade?: string; readonly score?: number };
  readonly previous?: { readonly scanId: string; readonly grade: string; readonly score: number };
  readonly certificate?: {
    readonly validTo: string;
    readonly daysLeft: number;
    readonly expired: boolean;
    readonly subjectCommonName: string | null;
    readonly issuer: string | null;
  };
}

export interface EmailContent {
  readonly subject: string;
  readonly text: string;
}

/** Removes control characters and collapses whitespace; for names shown in alerts. */
export function cleanText(value: string, maxLength = NAME_MAX_LENGTH): string {
  // eslint-disable-next-line no-control-regex
  const cleaned = value.replace(/[\u0000-\u001f\u007f-\u009f]+/g, " ").replace(/\s+/g, " ");
  return cleaned.trim().slice(0, maxLength);
}

function safeSite(site: AlertSite): AlertSite {
  return { id: site.id, name: cleanText(site.name), url: cleanText(site.url, 2_048) };
}

export function webhookPayload(
  site: AlertSite,
  alert: PlannedAlert,
  deliveryId: string,
  occurredAt: Date,
): WebhookPayload {
  const base = {
    version: WEBHOOK_PAYLOAD_VERSION,
    deliveryId,
    type: alert.event.type,
    occurredAt: occurredAt.toISOString(),
    site: safeSite(site),
  } as const;
  const { event } = alert;
  if (event.type === "grade_drop") {
    return {
      ...base,
      scan: { id: event.current.scanId, grade: event.current.grade, score: event.current.score },
      previous: {
        scanId: event.previous.scanId,
        grade: event.previous.grade,
        score: event.previous.score,
      },
    };
  }
  return {
    ...base,
    scan: { id: event.scanId },
    certificate: {
      validTo: event.certificate.validTo.toISOString(),
      daysLeft: event.daysLeft,
      expired: event.expired,
      subjectCommonName: event.certificate.subjectCommonName ?? null,
      issuer: event.certificate.issuer ?? null,
    },
  };
}

function plural(n: number, word: string): string {
  return `${String(n)} ${word}${n === 1 ? "" : "s"}`;
}

export function emailContent(site: AlertSite, alert: PlannedAlert): EmailContent {
  const { name, url } = safeSite(site);
  const { event } = alert;
  const footer = [
    "",
    "You are receiving this because an alert rule is set up for this site in header-auditor.",
    "Turn it off on the site's page in the dashboard.",
  ];
  if (event.type === "grade_drop") {
    return {
      subject: `[header-auditor] ${name}: grade dropped from ${event.previous.grade} to ${event.current.grade}`,
      text: [
        `The latest scan of ${url} graded ${event.current.grade} (${String(event.current.score)}/100).`,
        `The previous scan graded ${event.previous.grade} (${String(event.previous.score)}/100).`,
        "",
        "Open the scan report in the dashboard to see which checks got worse.",
        ...footer,
      ].join("\n"),
    };
  }
  const when = event.certificate.validTo.toISOString();
  const headline = event.expired
    ? `the TLS certificate expired on ${when}`
    : `the TLS certificate expires in ${plural(event.daysLeft, "day")}`;
  return {
    subject: event.expired
      ? `[header-auditor] ${name}: TLS certificate has expired`
      : `[header-auditor] ${name}: TLS certificate expires in ${plural(event.daysLeft, "day")}`,
    text: [
      `For ${url}, ${headline}.`,
      `Expiry: ${when}`,
      ...(event.certificate.subjectCommonName === undefined
        ? []
        : [`Subject: ${cleanText(event.certificate.subjectCommonName, 253)}`]),
      ...(event.certificate.issuer === undefined
        ? []
        : [`Issuer: ${cleanText(event.certificate.issuer, 200)}`]),
      "",
      "Renew the certificate (or check that automatic renewal is working) before browsers start refusing the site.",
      ...footer,
    ].join("\n"),
  };
}

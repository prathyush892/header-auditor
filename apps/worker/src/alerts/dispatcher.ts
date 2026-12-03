/**
 * After a scan succeeds: load the site's enabled rules, decide which fire,
 * claim each one (idempotency), send it, and record the outcome.
 *
 * Alerts are a side effect of a scan that has already been saved, so nothing
 * here may fail the scan: delivery problems become FAILED delivery rows (the
 * dashboard shows them), and an unexpected error is logged and swallowed by
 * the processor. Rules are delivered concurrently so one slow webhook can't
 * hold up the others, and each send has its own timeout.
 */
import type { Grade } from "../store.js";
import type { ProcessorLogger } from "../processor.js";
import { type CertificateFacts, planAlerts, type PlannedAlert } from "./evaluate.js";
import { type EmailSender, sendEmail } from "./email.js";
import { emailContent, webhookPayload, type AlertSite } from "./message.js";
import type { WorkerAlertStore } from "./store.js";
import { type DeliveryResult, sendWebhook, type WebhookOptions } from "./webhook.js";

/** Attempts per (rule, dedupe key); later scans retry a failed delivery up to this. */
export const DEFAULT_MAX_ATTEMPTS = 3;

export interface FinishedScan {
  readonly scanId: string;
  readonly grade: Grade;
  readonly score: number;
  readonly finishedAt: Date;
  readonly certificate: CertificateFacts | null;
}

export interface DispatchSummary {
  readonly planned: number;
  readonly sent: number;
  readonly failed: number;
  /** Already sent, in flight elsewhere, or out of attempts. */
  readonly skipped: number;
}

export interface AlertDispatcherDeps {
  readonly store: WorkerAlertStore;
  readonly logger: ProcessorLogger;
  readonly webhook: WebhookOptions;
  /** Undefined when SMTP isn't configured: email rules record a FAILED delivery. */
  readonly email?: EmailSender;
  readonly maxAttempts?: number;
  readonly now?: () => Date;
}

export type AlertDispatcher = (scan: FinishedScan) => Promise<DispatchSummary>;

const NOTHING: DispatchSummary = { planned: 0, sent: 0, failed: 0, skipped: 0 };

export function createAlertDispatcher(deps: AlertDispatcherDeps): AlertDispatcher {
  const now = deps.now ?? (() => new Date());
  const maxAttempts = deps.maxAttempts ?? DEFAULT_MAX_ATTEMPTS;

  function deliver(
    site: AlertSite,
    alert: PlannedAlert,
    deliveryId: string,
  ): Promise<DeliveryResult> {
    const { rule } = alert;
    if (rule.channel === "EMAIL") {
      return sendEmail(deps.email, { to: rule.target, ...emailContent(site, alert) }, (error) => {
        deps.logger.warn({ ruleId: rule.id, deliveryId, err: error }, "alert email failed");
      });
    }
    if (rule.webhookSecret === null) {
      // The database CHECK makes this impossible; fail closed rather than send unsigned.
      return Promise.resolve({ ok: false, error: "The webhook has no signing secret." });
    }
    const sentAt = now();
    return sendWebhook(
      {
        url: rule.target,
        secret: rule.webhookSecret,
        event: alert.event.type,
        deliveryId,
        body: JSON.stringify(webhookPayload(site, alert, deliveryId, sentAt)),
        now: sentAt,
      },
      deps.webhook,
    );
  }

  async function handle(
    site: AlertSite,
    alert: PlannedAlert,
    scanId: string,
  ): Promise<"sent" | "failed" | "skipped"> {
    const claim = await deps.store.claimDelivery(
      alert.rule.id,
      scanId,
      alert.dedupeKey,
      maxAttempts,
    );
    if (claim === null) return "skipped";
    const result = await deliver(site, alert, claim.deliveryId);
    await deps.store.finishDelivery(claim, result, now());
    // Ids and outcome only: targets can embed secrets (Slack/Discord webhook URLs).
    deps.logger.info(
      {
        scanId,
        ruleId: alert.rule.id,
        deliveryId: claim.deliveryId,
        channel: alert.rule.channel,
        event: alert.event.type,
        attempt: claim.attempt,
        ok: result.ok,
        ...(result.ok ? {} : { reason: result.error }),
      },
      result.ok ? "alert sent" : "alert delivery failed",
    );
    return result.ok ? "sent" : "failed";
  }

  return async function dispatch(scan: FinishedScan): Promise<DispatchSummary> {
    const context = await deps.store.loadContext(scan.scanId);
    if (context === null || context.rules.length === 0) return NOTHING;
    const planned = planAlerts(
      context.rules,
      {
        current: {
          scanId: scan.scanId,
          grade: scan.grade,
          score: scan.score,
          finishedAt: scan.finishedAt,
        },
        previous: context.previous,
        certificate: scan.certificate,
      },
      now(),
    );
    if (planned.length === 0) return NOTHING;
    const outcomes = await Promise.all(
      planned.map((alert) =>
        handle(context.site, alert, scan.scanId).catch((error: unknown) => {
          // A store error for one rule must not stop the others.
          deps.logger.error(
            { scanId: scan.scanId, ruleId: alert.rule.id, err: error },
            "alert handling error",
          );
          return "failed" as const;
        }),
      ),
    );
    const summary = { planned: planned.length, sent: 0, failed: 0, skipped: 0 };
    for (const outcome of outcomes) {
      if (outcome === "sent") summary.sent += 1;
      else if (outcome === "failed") summary.failed += 1;
      else summary.skipped += 1;
    }
    return summary;
  };
}

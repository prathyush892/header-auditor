/**
 * The worker's view of alert rules and deliveries.
 *
 * `claimDelivery` is the idempotency gate. It inserts the (rule, dedupeKey)
 * row *before* anything is sent, and only the caller that wins the insert
 * sends. So two workers handling the same scan (a redelivered job), or a
 * daily re-scan of the same expiring certificate, produce one alert, not
 * several. A FAILED delivery can be claimed again (up to `maxAttempts`) by a
 * later scan with the same key; a SENT or in-flight one can't.
 *
 * The trade-off is at-most-once: if a worker dies between the claim and the
 * send, that row stays PENDING and the alert is not retried. For "your grade
 * dropped" that beats sending duplicates on every retry.
 */
import { randomUUID } from "node:crypto";

import type { Grade } from "../store.js";
import type { AlertRule, GradedScan } from "./evaluate.js";
import type { AlertSite } from "./message.js";
import type { DeliveryResult } from "./webhook.js";

export interface AlertContext {
  readonly site: AlertSite;
  /** Enabled rules only. */
  readonly rules: readonly AlertRule[];
  /** The latest successful scan of the site before this one. */
  readonly previous: GradedScan | null;
}

export interface DeliveryClaim {
  readonly deliveryId: string;
  readonly ruleId: string;
  readonly attempt: number;
}

export interface WorkerAlertStore {
  /** Null when the scan (or its site) no longer exists. */
  loadContext(scanId: string): Promise<AlertContext | null>;
  /** Null when this alert was already sent, is being sent, or ran out of attempts. */
  claimDelivery(
    ruleId: string,
    scanId: string,
    dedupeKey: string,
    maxAttempts: number,
  ): Promise<DeliveryClaim | null>;
  /** PENDING -> SENT (and stamps the rule's lastTriggeredAt) or FAILED with a reason. */
  finishDelivery(claim: DeliveryClaim, result: DeliveryResult, at: Date): Promise<void>;
}

type DeliveryStatus = "PENDING" | "SENT" | "FAILED";

export interface MemoryDelivery {
  readonly id: string;
  readonly ruleId: string;
  readonly scanId: string;
  readonly dedupeKey: string;
  status: DeliveryStatus;
  attempts: number;
  error: string | null;
  sentAt: Date | null;
}

interface MemoryScanEntry {
  readonly scanId: string;
  readonly siteId: string;
  readonly createdAt: Date;
  readonly grade: Grade | null;
  readonly score: number | null;
}

/** In-process store for processor and dispatcher tests. */
export class MemoryWorkerAlertStore implements WorkerAlertStore {
  readonly sites = new Map<string, AlertSite>();
  readonly rules = new Map<string, AlertRule & { siteId: string; enabled: boolean }>();
  readonly scans = new Map<string, MemoryScanEntry>();
  readonly deliveries: MemoryDelivery[] = [];
  readonly lastTriggered = new Map<string, Date>();

  loadContext(scanId: string): Promise<AlertContext | null> {
    const scan = this.scans.get(scanId);
    const site = scan === undefined ? undefined : this.sites.get(scan.siteId);
    if (scan === undefined || site === undefined) return Promise.resolve(null);
    const [previous] = [...this.scans.values()]
      .filter(
        (s) =>
          s.siteId === scan.siteId &&
          s.scanId !== scanId &&
          s.grade !== null &&
          s.score !== null &&
          s.createdAt.getTime() <= scan.createdAt.getTime(),
      )
      .sort((a, b) => b.createdAt.getTime() - a.createdAt.getTime());
    return Promise.resolve({
      site,
      rules: [...this.rules.values()]
        .filter((r) => r.siteId === scan.siteId && r.enabled)
        .map(({ siteId: _siteId, enabled: _enabled, ...rule }) => rule),
      previous:
        previous === undefined || previous.grade === null || previous.score === null
          ? null
          : { scanId: previous.scanId, grade: previous.grade, score: previous.score },
    });
  }

  claimDelivery(
    ruleId: string,
    scanId: string,
    dedupeKey: string,
    maxAttempts: number,
  ): Promise<DeliveryClaim | null> {
    const existing = this.deliveries.find((d) => d.ruleId === ruleId && d.dedupeKey === dedupeKey);
    if (existing === undefined) {
      const row: MemoryDelivery = {
        id: randomUUID(),
        ruleId,
        scanId,
        dedupeKey,
        status: "PENDING",
        attempts: 1,
        error: null,
        sentAt: null,
      };
      this.deliveries.push(row);
      return Promise.resolve({ deliveryId: row.id, ruleId, attempt: 1 });
    }
    if (existing.status !== "FAILED" || existing.attempts >= maxAttempts) {
      return Promise.resolve(null);
    }
    existing.status = "PENDING";
    existing.attempts += 1;
    existing.error = null;
    return Promise.resolve({ deliveryId: existing.id, ruleId, attempt: existing.attempts });
  }

  finishDelivery(claim: DeliveryClaim, result: DeliveryResult, at: Date): Promise<void> {
    const row = this.deliveries.find((d) => d.id === claim.deliveryId);
    if (row?.status !== "PENDING") return Promise.resolve();
    if (result.ok) {
      Object.assign(row, { status: "SENT", sentAt: at, error: null });
      this.lastTriggered.set(row.ruleId, at);
    } else {
      Object.assign(row, { status: "FAILED", error: result.error });
    }
    return Promise.resolve();
  }
}

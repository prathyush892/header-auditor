/**
 * Persistence boundary for alert rules (roadmap step 23).
 *
 * Every method is scoped by the owner, like `SiteStore`: a rule is reached
 * through its site, and a site that belongs to someone else looks exactly
 * like one that doesn't exist. The worker evaluates and delivers alerts; the
 * API only manages rules and shows the latest delivery of each.
 */
import { randomUUID } from "node:crypto";

import type { MemorySiteStore } from "../sites/store.js";

export const ALERT_KINDS = ["GRADE_DROP", "CERT_EXPIRY"] as const;
export type AlertKind = (typeof ALERT_KINDS)[number];

export const ALERT_CHANNELS = ["EMAIL", "WEBHOOK"] as const;
export type AlertChannel = (typeof ALERT_CHANNELS)[number];

export type DeliveryStatus = "PENDING" | "SENT" | "FAILED";

export interface DeliveryRecord {
  readonly status: DeliveryStatus;
  readonly error: string | null;
  readonly createdAt: Date;
  readonly sentAt: Date | null;
}

export interface AlertRuleRecord {
  readonly id: string;
  readonly siteId: string;
  readonly kind: AlertKind;
  readonly channel: AlertChannel;
  /** The owner's email address, or an https webhook URL. */
  readonly target: string;
  /** Set exactly for CERT_EXPIRY rules (1-365). */
  readonly certExpiryDays: number | null;
  readonly enabled: boolean;
  /** Set exactly for WEBHOOK rules. */
  readonly webhookSecret: string | null;
  readonly lastTriggeredAt: Date | null;
  readonly createdAt: Date;
  readonly updatedAt: Date;
  /** The most recent delivery attempt, if any. */
  readonly lastDelivery: DeliveryRecord | null;
}

export interface NewAlertRule {
  readonly kind: AlertKind;
  readonly channel: AlertChannel;
  readonly target: string;
  readonly certExpiryDays: number | null;
  readonly webhookSecret: string | null;
}

export interface AlertRulePatch {
  readonly enabled?: boolean | undefined;
  /** Only meaningful for CERT_EXPIRY rules; the route rejects it for others. */
  readonly certExpiryDays?: number | undefined;
}

export type CreateRuleResult =
  | { readonly kind: "ok"; readonly rule: AlertRuleRecord }
  | { readonly kind: "site_not_found" }
  /** Same site, kind, channel and target already exist. */
  | { readonly kind: "exists" }
  | { readonly kind: "limit"; readonly max: number };

export interface AlertStore {
  /** Null when the site doesn't exist or isn't the owner's. Oldest rule first. */
  listRules(ownerId: string, siteId: string): Promise<AlertRuleRecord[] | null>;
  findRule(ownerId: string, siteId: string, ruleId: string): Promise<AlertRuleRecord | null>;
  createRule(
    ownerId: string,
    siteId: string,
    rule: NewAlertRule,
    maxPerSite: number,
  ): Promise<CreateRuleResult>;
  /** Null when the rule (or its site) isn't the owner's. */
  updateRule(
    ownerId: string,
    siteId: string,
    ruleId: string,
    patch: AlertRulePatch,
  ): Promise<AlertRuleRecord | null>;
  /** False when there was nothing of the owner's to delete. */
  deleteRule(ownerId: string, siteId: string, ruleId: string): Promise<boolean>;
}

type StoredRule = Omit<AlertRuleRecord, "lastDelivery">;

/** In-process store for tests and dev-api; reads sites from `MemorySiteStore`. */
export class MemoryAlertStore implements AlertStore {
  private readonly rules = new Map<string, StoredRule>();
  private readonly deliveries = new Map<string, DeliveryRecord>();

  constructor(
    private readonly sites: MemorySiteStore,
    private readonly now: () => Date = () => new Date(),
  ) {}

  async listRules(ownerId: string, siteId: string): Promise<AlertRuleRecord[] | null> {
    if ((await this.sites.findSite(ownerId, siteId)) === null) return null;
    // Two rules created in the same millisecond tie on createdAt. Their ids are
    // random UUIDs, so breaking the tie by id would order them at random.
    // Array#sort is stable and the Map keeps insertion order, so ties stay in
    // creation order, which is what "oldest first" means.
    return this.ofSite(siteId)
      .sort((a, b) => a.createdAt.getTime() - b.createdAt.getTime())
      .map((rule) => this.withDelivery(rule));
  }

  async findRule(ownerId: string, siteId: string, ruleId: string): Promise<AlertRuleRecord | null> {
    if ((await this.sites.findSite(ownerId, siteId)) === null) return null;
    const rule = this.rules.get(ruleId);
    return rule?.siteId === siteId ? this.withDelivery(rule) : null;
  }

  async createRule(
    ownerId: string,
    siteId: string,
    rule: NewAlertRule,
    maxPerSite: number,
  ): Promise<CreateRuleResult> {
    if ((await this.sites.findSite(ownerId, siteId)) === null) return { kind: "site_not_found" };
    // No await from here to the insert, so check and write are atomic.
    const existing = this.ofSite(siteId);
    if (
      existing.some(
        (r) => r.kind === rule.kind && r.channel === rule.channel && r.target === rule.target,
      )
    ) {
      return { kind: "exists" };
    }
    if (existing.length >= maxPerSite) return { kind: "limit", max: maxPerSite };
    const at = this.now();
    const stored: StoredRule = {
      ...rule,
      id: randomUUID(),
      siteId,
      enabled: true,
      lastTriggeredAt: null,
      createdAt: at,
      updatedAt: at,
    };
    this.rules.set(stored.id, stored);
    return { kind: "ok", rule: this.withDelivery(stored) };
  }

  async updateRule(
    ownerId: string,
    siteId: string,
    ruleId: string,
    patch: AlertRulePatch,
  ): Promise<AlertRuleRecord | null> {
    const found = await this.findRule(ownerId, siteId, ruleId);
    const rule = this.rules.get(ruleId);
    if (found === null || rule === undefined) return null;
    const updated: StoredRule = {
      ...rule,
      ...(patch.enabled === undefined ? {} : { enabled: patch.enabled }),
      ...(patch.certExpiryDays === undefined || rule.kind !== "CERT_EXPIRY"
        ? {}
        : { certExpiryDays: patch.certExpiryDays }),
      updatedAt: this.now(),
    };
    this.rules.set(ruleId, updated);
    return this.withDelivery(updated);
  }

  async deleteRule(ownerId: string, siteId: string, ruleId: string): Promise<boolean> {
    if ((await this.findRule(ownerId, siteId, ruleId)) === null) return false;
    this.rules.delete(ruleId);
    this.deliveries.delete(ruleId);
    return true;
  }

  /** Test helper: what the worker would have written for the rule's latest delivery. */
  recordDelivery(ruleId: string, delivery: DeliveryRecord): void {
    this.deliveries.set(ruleId, delivery);
  }

  private ofSite(siteId: string): StoredRule[] {
    // A deleted site takes its rules with it, like ON DELETE CASCADE.
    const live = new Set(this.sites.all().map((s) => s.id));
    return [...this.rules.values()].filter((r) => r.siteId === siteId && live.has(r.siteId));
  }

  private withDelivery(rule: StoredRule): AlertRuleRecord {
    return { ...rule, lastDelivery: this.deliveries.get(rule.id) ?? null };
  }
}

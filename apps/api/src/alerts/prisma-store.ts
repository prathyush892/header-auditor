/**
 * `AlertStore` on PostgreSQL through Prisma, typed structurally like the
 * other stores (tests pass the real generated client).
 *
 * Ownership is part of every WHERE clause (`site: { ownerId }`), so a rule
 * can't be read or changed through someone else's site even for one
 * statement. `createRule` locks the site row, so "count, check for a
 * duplicate, insert" can't be raced past the per-site limit.
 */
import { isUniqueViolation } from "../auth/prisma-store.js";
import type {
  AlertChannel,
  AlertKind,
  AlertRuleRecord,
  AlertStore,
  CreateRuleResult,
  DeliveryStatus,
} from "./store.js";

interface DeliveryRow {
  status: DeliveryStatus;
  error: string | null;
  createdAt: Date;
  sentAt: Date | null;
}

interface RuleRow {
  id: string;
  siteId: string;
  kind: AlertKind;
  channel: AlertChannel;
  target: string;
  certExpiryDays: number | null;
  enabled: boolean;
  webhookSecret: string | null;
  lastTriggeredAt: Date | null;
  createdAt: Date;
  updatedAt: Date;
  deliveries: DeliveryRow[];
}

interface RuleSelect {
  id: true;
  siteId: true;
  kind: true;
  channel: true;
  target: true;
  certExpiryDays: true;
  enabled: true;
  webhookSecret: true;
  lastTriggeredAt: true;
  createdAt: true;
  updatedAt: true;
  deliveries: {
    select: { status: true; error: true; createdAt: true; sentAt: true };
    orderBy: [{ createdAt: "desc" }, { id: "desc" }];
    take: 1;
  };
}

const RULE_SELECT: RuleSelect = {
  id: true,
  siteId: true,
  kind: true,
  channel: true,
  target: true,
  certExpiryDays: true,
  enabled: true,
  webhookSecret: true,
  lastTriggeredAt: true,
  createdAt: true,
  updatedAt: true,
  deliveries: {
    select: { status: true, error: true, createdAt: true, sentAt: true },
    orderBy: [{ createdAt: "desc" }, { id: "desc" }],
    take: 1,
  },
};

interface OwnedRuleWhere {
  id: string;
  siteId: string;
  site: { ownerId: string };
  kind?: "CERT_EXPIRY";
}

interface AlertRuleDelegate {
  findMany(args: {
    where: { siteId: string };
    orderBy: [{ createdAt: "asc" }, { id: "asc" }];
    select: RuleSelect;
  }): PromiseLike<RuleRow[]>;
  findFirst(args: { where: OwnedRuleWhere; select: RuleSelect }): PromiseLike<RuleRow | null>;
  count(args: {
    where:
      | { siteId: string }
      | { siteId: string; kind: AlertKind; channel: AlertChannel; target: string };
  }): PromiseLike<number>;
  create(args: {
    data: {
      siteId: string;
      kind: AlertKind;
      channel: AlertChannel;
      target: string;
      certExpiryDays: number | null;
      webhookSecret: string | null;
    };
    select: RuleSelect;
  }): PromiseLike<RuleRow>;
  updateMany(args: {
    where: OwnedRuleWhere;
    data: { enabled?: boolean; certExpiryDays?: number };
  }): PromiseLike<{ count: number }>;
  deleteMany(args: { where: OwnedRuleWhere }): PromiseLike<{ count: number }>;
}

interface SiteDelegate {
  findFirst(args: {
    where: { id: string; ownerId: string };
    select: { id: true };
  }): PromiseLike<{ id: string } | null>;
}

export interface PrismaAlertTransaction {
  readonly alertRule: AlertRuleDelegate;
  $queryRaw(query: TemplateStringsArray, ...values: unknown[]): PromiseLike<unknown>;
}

export interface PrismaAlertClient {
  readonly alertRule: AlertRuleDelegate;
  readonly site: SiteDelegate;
  $transaction<R>(fn: (tx: PrismaAlertTransaction) => Promise<R>): Promise<R>;
}

function toRecord(row: RuleRow): AlertRuleRecord {
  const { deliveries, ...rule } = row;
  return { ...rule, lastDelivery: deliveries[0] ?? null };
}

function owned(ownerId: string, siteId: string, ruleId: string): OwnedRuleWhere {
  return { id: ruleId, siteId, site: { ownerId } };
}

export function createPrismaAlertStore(client: PrismaAlertClient): AlertStore {
  async function findRule(
    ownerId: string,
    siteId: string,
    ruleId: string,
  ): Promise<AlertRuleRecord | null> {
    const row = await client.alertRule.findFirst({
      where: owned(ownerId, siteId, ruleId),
      select: RULE_SELECT,
    });
    return row === null ? null : toRecord(row);
  }

  return {
    async listRules(ownerId, siteId) {
      const site = await client.site.findFirst({
        where: { id: siteId, ownerId },
        select: { id: true },
      });
      if (site === null) return null;
      const rows = await client.alertRule.findMany({
        where: { siteId },
        orderBy: [{ createdAt: "asc" }, { id: "asc" }],
        select: RULE_SELECT,
      });
      return rows.map(toRecord);
    },

    findRule,

    async createRule(ownerId, siteId, rule, maxPerSite): Promise<CreateRuleResult> {
      try {
        return await client.$transaction(async (tx): Promise<CreateRuleResult> => {
          const locked = (await tx.$queryRaw`
            SELECT 1 FROM "sites" WHERE "id" = ${siteId}::uuid AND "owner_id" = ${ownerId}::uuid
            FOR UPDATE`) as unknown[];
          if (locked.length === 0) return { kind: "site_not_found" };
          const duplicates = await tx.alertRule.count({
            where: { siteId, kind: rule.kind, channel: rule.channel, target: rule.target },
          });
          if (duplicates > 0) return { kind: "exists" };
          if ((await tx.alertRule.count({ where: { siteId } })) >= maxPerSite) {
            return { kind: "limit", max: maxPerSite };
          }
          const row = await tx.alertRule.create({
            data: { siteId, ...rule },
            select: RULE_SELECT,
          });
          return { kind: "ok", rule: toRecord(row) };
        });
      } catch (error) {
        // The site lock makes this unreachable in practice; the unique index is the backstop.
        if (isUniqueViolation(error)) return { kind: "exists" };
        throw error;
      }
    },

    async updateRule(ownerId, siteId, ruleId, patch) {
      const where = owned(ownerId, siteId, ruleId);
      if (patch.enabled !== undefined || patch.certExpiryDays !== undefined) {
        await client.alertRule.updateMany({
          // Days only ever change on a certificate rule; the CHECK backs this up.
          where: patch.certExpiryDays === undefined ? where : { ...where, kind: "CERT_EXPIRY" },
          data: {
            ...(patch.enabled === undefined ? {} : { enabled: patch.enabled }),
            ...(patch.certExpiryDays === undefined ? {} : { certExpiryDays: patch.certExpiryDays }),
          },
        });
      }
      return findRule(ownerId, siteId, ruleId);
    },

    async deleteRule(ownerId, siteId, ruleId) {
      const { count } = await client.alertRule.deleteMany({
        where: owned(ownerId, siteId, ruleId),
      });
      return count > 0;
    },
  };
}

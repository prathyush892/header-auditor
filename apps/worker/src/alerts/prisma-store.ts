/**
 * `WorkerAlertStore` on PostgreSQL through Prisma, typed structurally like
 * the scan store (tests pass the generated client).
 *
 * The unique index on alert_deliveries (rule_id, dedupe_key) does the real
 * work: `claimDelivery` is an INSERT that only one caller can win, and a
 * retry of a failed delivery is a conditional UPDATE (status = 'FAILED' AND
 * attempts < max) that only one caller can win either.
 */
import type { Grade } from "../store.js";
import type { AlertChannel, AlertKind, AlertRule } from "./evaluate.js";
import type { AlertContext, DeliveryClaim, WorkerAlertStore } from "./store.js";

interface RuleRow {
  id: string;
  kind: AlertKind;
  channel: AlertChannel;
  target: string;
  certExpiryDays: number | null;
  webhookSecret: string | null;
}

interface ScanDelegate {
  findUnique(args: {
    where: { id: string };
    select: {
      siteId: true;
      createdAt: true;
      site: {
        select: {
          id: true;
          name: true;
          url: true;
          alertRules: {
            where: { enabled: true };
            orderBy: [{ createdAt: "asc" }, { id: "asc" }];
            select: {
              id: true;
              kind: true;
              channel: true;
              target: true;
              certExpiryDays: true;
              webhookSecret: true;
            };
          };
        };
      };
    };
  }): PromiseLike<{
    siteId: string;
    createdAt: Date;
    site: { id: string; name: string; url: string; alertRules: RuleRow[] };
  } | null>;
  findFirst(args: {
    where: {
      siteId: string;
      status: "SUCCEEDED";
      id: { not: string };
      createdAt: { lte: Date };
    };
    orderBy: [{ createdAt: "desc" }, { id: "desc" }];
    select: { id: true; grade: true; score: true };
  }): PromiseLike<{ id: string; grade: Grade | null; score: number | null } | null>;
}

interface DeliveryDelegate {
  create(args: {
    data: { ruleId: string; scanId: string; dedupeKey: string };
    select: { id: true };
  }): PromiseLike<{ id: string }>;
  updateMany(
    args:
      | {
          where: {
            ruleId: string;
            dedupeKey: string;
            status: "FAILED";
            attempts: { lt: number };
          };
          data: { status: "PENDING"; attempts: { increment: 1 }; error: null; scanId: string };
        }
      | {
          where: { id: string; status: "PENDING" };
          data: { status: "SENT"; sentAt: Date; error: null } | { status: "FAILED"; error: string };
        },
  ): PromiseLike<{ count: number }>;
  findFirst(args: {
    where: { ruleId: string; dedupeKey: string; status: "PENDING" };
    select: { id: true; attempts: true };
  }): PromiseLike<{ id: string; attempts: number } | null>;
}

interface RuleDelegate {
  updateMany(args: {
    where: { id: string };
    data: { lastTriggeredAt: Date };
  }): PromiseLike<{ count: number }>;
}

export interface PrismaWorkerAlertClient {
  readonly scan: ScanDelegate;
  readonly alertDelivery: DeliveryDelegate;
  readonly alertRule: RuleDelegate;
}

function prismaCode(error: unknown): string | undefined {
  const code = (error as { code?: unknown } | null)?.code;
  return typeof code === "string" ? code : undefined;
}

/** Error messages are capped by the column; ours are short fixed strings anyway. */
const ERROR_MAX_LENGTH = 500;

export function createPrismaWorkerAlertStore(client: PrismaWorkerAlertClient): WorkerAlertStore {
  return {
    async loadContext(scanId): Promise<AlertContext | null> {
      const scan = await client.scan.findUnique({
        where: { id: scanId },
        select: {
          siteId: true,
          createdAt: true,
          site: {
            select: {
              id: true,
              name: true,
              url: true,
              alertRules: {
                where: { enabled: true },
                orderBy: [{ createdAt: "asc" }, { id: "asc" }],
                select: {
                  id: true,
                  kind: true,
                  channel: true,
                  target: true,
                  certExpiryDays: true,
                  webhookSecret: true,
                },
              },
            },
          },
        },
      });
      if (scan === null) return null;
      const previous = await client.scan.findFirst({
        where: {
          siteId: scan.siteId,
          status: "SUCCEEDED",
          id: { not: scanId },
          createdAt: { lte: scan.createdAt },
        },
        orderBy: [{ createdAt: "desc" }, { id: "desc" }],
        select: { id: true, grade: true, score: true },
      });
      const rules: AlertRule[] = scan.site.alertRules.map((rule) => ({ ...rule }));
      return {
        site: { id: scan.site.id, name: scan.site.name, url: scan.site.url },
        rules,
        previous:
          previous === null || previous.grade === null || previous.score === null
            ? null
            : { scanId: previous.id, grade: previous.grade, score: previous.score },
      };
    },

    async claimDelivery(ruleId, scanId, dedupeKey, maxAttempts): Promise<DeliveryClaim | null> {
      try {
        const row = await client.alertDelivery.create({
          data: { ruleId, scanId, dedupeKey },
          select: { id: true },
        });
        return { deliveryId: row.id, ruleId, attempt: 1 };
      } catch (error) {
        const code = prismaCode(error);
        // The rule or scan was deleted a moment ago: nothing to send.
        if (code === "P2003") return null;
        if (code !== "P2002") throw error;
      }
      const { count } = await client.alertDelivery.updateMany({
        where: { ruleId, dedupeKey, status: "FAILED", attempts: { lt: maxAttempts } },
        data: { status: "PENDING", attempts: { increment: 1 }, error: null, scanId },
      });
      if (count === 0) return null;
      const row = await client.alertDelivery.findFirst({
        where: { ruleId, dedupeKey, status: "PENDING" },
        select: { id: true, attempts: true },
      });
      return row === null ? null : { deliveryId: row.id, ruleId, attempt: row.attempts };
    },

    async finishDelivery(claim, result, at) {
      const where = { id: claim.deliveryId, status: "PENDING" } as const;
      if (!result.ok) {
        await client.alertDelivery.updateMany({
          where,
          data: { status: "FAILED", error: result.error.slice(0, ERROR_MAX_LENGTH) },
        });
        return;
      }
      const { count } = await client.alertDelivery.updateMany({
        where,
        data: { status: "SENT", sentAt: at, error: null },
      });
      if (count > 0) {
        await client.alertRule.updateMany({
          where: { id: claim.ruleId },
          data: { lastTriggeredAt: at },
        });
      }
    },
  };
}

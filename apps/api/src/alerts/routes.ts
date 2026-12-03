/**
 * Alert rules (roadmap step 23), signed in and owner-scoped like /sites:
 *
 *   GET    /sites/:id/alerts             rules, oldest first, with each one's latest delivery
 *   POST   /sites/:id/alerts             create a rule (201)
 *   PATCH  /sites/:id/alerts/:ruleId     enable/disable, or change certExpiryDays
 *   DELETE /sites/:id/alerts/:ruleId     remove (204)
 *
 * The API only manages rules. The worker decides when one fires (after each
 * successful scan) and delivers it.
 *
 * Email alerts always go to the account's own address. Letting a user type
 * any address would turn the scanner into a way to send mail to strangers;
 * with no address-confirmation flow yet, the signed-in address is the only
 * one we know the user controls.
 */
import type { FastifyInstance, FastifyRequest } from "fastify";
import { z } from "zod";

import { requireAuth } from "../auth/plugin.js";
import type { AlertsConfig } from "../config.js";
import { AppError } from "../errors.js";
import { isUuid } from "../sites/routes.js";
import type {
  AlertChannel,
  AlertKind,
  AlertRulePatch,
  AlertRuleRecord,
  AlertStore,
  DeliveryStatus,
  NewAlertRule,
} from "./store.js";
import { generateWebhookSecret, normalizeWebhookUrl } from "./target.js";

export interface AlertsOptions {
  readonly store: AlertStore;
  /** Injected in tests to get predictable secrets. */
  readonly generateSecret?: () => string;
}

export const CERT_EXPIRY_DAYS_MIN = 1;
export const CERT_EXPIRY_DAYS_MAX = 365;
/** Used when a certificate rule is created without `certExpiryDays`. */
export const DEFAULT_CERT_EXPIRY_DAYS = 14;

export interface PublicAlertRule {
  readonly id: string;
  readonly kind: Lowercase<AlertKind>;
  readonly channel: Lowercase<AlertChannel>;
  readonly target: string;
  readonly certExpiryDays: number | null;
  readonly enabled: boolean;
  /**
   * HMAC-SHA256 key for verifying webhook signatures; null for email rules.
   * Shown to the owner (they configure it on the receiving end), never logged.
   */
  readonly webhookSecret: string | null;
  readonly lastTriggeredAt: string | null;
  readonly createdAt: string;
  readonly updatedAt: string;
  readonly lastDelivery: {
    readonly status: Lowercase<DeliveryStatus>;
    /** Short, fixed reason when the last send failed. */
    readonly error: string | null;
    readonly at: string;
    readonly sentAt: string | null;
  } | null;
}

export function toPublicAlertRule(rule: AlertRuleRecord): PublicAlertRule {
  const delivery = rule.lastDelivery;
  return {
    id: rule.id,
    kind: rule.kind.toLowerCase() as Lowercase<AlertKind>,
    channel: rule.channel.toLowerCase() as Lowercase<AlertChannel>,
    target: rule.target,
    certExpiryDays: rule.certExpiryDays,
    enabled: rule.enabled,
    webhookSecret: rule.webhookSecret,
    lastTriggeredAt: rule.lastTriggeredAt?.toISOString() ?? null,
    createdAt: rule.createdAt.toISOString(),
    updatedAt: rule.updatedAt.toISOString(),
    lastDelivery:
      delivery === null
        ? null
        : {
            status: delivery.status.toLowerCase() as Lowercase<DeliveryStatus>,
            error: delivery.error,
            at: delivery.createdAt.toISOString(),
            sentAt: delivery.sentAt?.toISOString() ?? null,
          },
  };
}

const daysSchema = z
  .number()
  .int("must be a whole number of days")
  .min(CERT_EXPIRY_DAYS_MIN, `must be at least ${String(CERT_EXPIRY_DAYS_MIN)}`)
  .max(CERT_EXPIRY_DAYS_MAX, `must be at most ${String(CERT_EXPIRY_DAYS_MAX)}`);

const kindSchema = z
  .enum(["grade_drop", "cert_expiry"])
  .transform((value) => value.toUpperCase() as AlertKind);

const patchBody = z
  .strictObject({
    enabled: z.boolean().optional(),
    certExpiryDays: daysSchema.optional(),
  })
  .refine((patch) => Object.values(patch).some((value) => value !== undefined), {
    message: "must change at least one field",
  });

const siteParams = z.object({ id: z.string() });
const ruleParams = z.object({ id: z.string(), ruleId: z.string() });

function siteNotFound(): AppError {
  return new AppError(404, "SITE_NOT_FOUND", "Site not found");
}

function ruleNotFound(): AppError {
  return new AppError(404, "ALERT_RULE_NOT_FOUND", "Alert rule not found");
}

function validationFailed(path: string, message: string): AppError {
  return new AppError(400, "VALIDATION_FAILED", "Request validation failed", {
    details: [{ path, message }],
  });
}

/** A malformed id can't match anything; answer 404 like any other miss. */
function idsFrom(request: FastifyRequest): { siteId: string; ruleId: string | undefined } {
  const params = request.params as Record<string, unknown>;
  if ("ruleId" in params) {
    const { id, ruleId } = ruleParams.parse(params);
    const siteId = id.toLowerCase();
    if (!isUuid(siteId)) throw siteNotFound();
    const rule = ruleId.toLowerCase();
    if (!isUuid(rule)) throw ruleNotFound();
    return { siteId, ruleId: rule };
  }
  const siteId = siteParams.parse(params).id.toLowerCase();
  if (!isUuid(siteId)) throw siteNotFound();
  return { siteId, ruleId: undefined };
}

function requireRuleId(ruleId: string | undefined): string {
  if (ruleId === undefined) throw ruleNotFound();
  return ruleId;
}

export function registerAlertRoutes(
  app: FastifyInstance,
  config: AlertsConfig,
  options: AlertsOptions,
): void {
  const { store } = options;
  const generateSecret = options.generateSecret ?? generateWebhookSecret;

  const webhookUrl = z.string().transform((value, ctx) => {
    const result = normalizeWebhookUrl(value, { allowPrivateTargets: config.allowPrivateTargets });
    if (result.ok) return result.value;
    ctx.addIssue({ code: "custom", message: result.reason });
    return z.NEVER;
  });

  const createBody = z.discriminatedUnion("channel", [
    z.strictObject({
      kind: kindSchema,
      channel: z.literal("email"),
      certExpiryDays: daysSchema.optional(),
    }),
    z.strictObject({
      kind: kindSchema,
      channel: z.literal("webhook"),
      target: webhookUrl,
      certExpiryDays: daysSchema.optional(),
    }),
  ]);

  function newRule(body: z.infer<typeof createBody>, email: string): NewAlertRule {
    if (body.kind !== "CERT_EXPIRY" && body.certExpiryDays !== undefined) {
      throw validationFailed("certExpiryDays", "only applies to cert_expiry rules");
    }
    const certExpiryDays =
      body.kind === "CERT_EXPIRY" ? (body.certExpiryDays ?? DEFAULT_CERT_EXPIRY_DAYS) : null;
    return body.channel === "email"
      ? {
          kind: body.kind,
          channel: "EMAIL",
          target: email.toLowerCase(),
          certExpiryDays,
          webhookSecret: null,
        }
      : {
          kind: body.kind,
          channel: "WEBHOOK",
          target: body.target,
          certExpiryDays,
          webhookSecret: generateSecret(),
        };
  }

  app.get("/sites/:id/alerts", async (request): Promise<{ items: PublicAlertRule[] }> => {
    const { user } = requireAuth(request);
    const { siteId } = idsFrom(request);
    const rules = await store.listRules(user.id, siteId);
    if (rules === null) throw siteNotFound();
    return { items: rules.map(toPublicAlertRule) };
  });

  app.post("/sites/:id/alerts", async (request, reply) => {
    const { user } = requireAuth(request);
    const { siteId } = idsFrom(request);
    const rule = newRule(createBody.parse(request.body), user.email);
    const result = await store.createRule(user.id, siteId, rule, config.maxRulesPerSite);
    switch (result.kind) {
      case "site_not_found":
        throw siteNotFound();
      case "exists":
        throw new AppError(409, "ALERT_RULE_EXISTS", "This site already has that alert");
      case "limit":
        throw new AppError(
          409,
          "ALERT_RULE_LIMIT",
          `A site can have at most ${String(result.max)} alert rules`,
        );
      case "ok":
        // Never the target: webhook URLs often carry their own secret (Slack, Discord).
        request.log.info(
          {
            userId: user.id,
            siteId,
            ruleId: result.rule.id,
            kind: rule.kind,
            channel: rule.channel,
          },
          "alert rule created",
        );
        return reply.status(201).send(toPublicAlertRule(result.rule));
    }
  });

  app.patch("/sites/:id/alerts/:ruleId", async (request): Promise<PublicAlertRule> => {
    const { user } = requireAuth(request);
    const ids = idsFrom(request);
    const ruleId = requireRuleId(ids.ruleId);
    const patch: AlertRulePatch = patchBody.parse(request.body);
    const existing = await store.findRule(user.id, ids.siteId, ruleId);
    if (existing === null) throw ruleNotFound();
    if (patch.certExpiryDays !== undefined && existing.kind !== "CERT_EXPIRY") {
      throw validationFailed("certExpiryDays", "only applies to cert_expiry rules");
    }
    const updated = await store.updateRule(user.id, ids.siteId, ruleId, patch);
    if (updated === null) throw ruleNotFound();
    request.log.info({ userId: user.id, siteId: ids.siteId, ruleId }, "alert rule updated");
    return toPublicAlertRule(updated);
  });

  app.delete("/sites/:id/alerts/:ruleId", async (request, reply) => {
    const { user } = requireAuth(request);
    const ids = idsFrom(request);
    const ruleId = requireRuleId(ids.ruleId);
    if (!(await store.deleteRule(user.id, ids.siteId, ruleId))) throw ruleNotFound();
    request.log.info({ userId: user.id, siteId: ids.siteId, ruleId }, "alert rule deleted");
    return reply.status(204).send();
  });
}
